/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Counted string operations use the Windows RTL contracts implemented by Wine.
 */
#include "wine-host.h"
#include "winnls.h"

NTSTATUS WINAPI RtlUTF8ToUnicodeN(WCHAR* output, DWORD capacity, DWORD* actual,
    const char* source, DWORD bytes)
{
    if (!source || !actual) return STATUS_INVALID_PARAMETER;
    *actual = 0;
    while (bytes) {
        DWORD chunk = min(bytes, 65500u);
        if (chunk < bytes) {
            while (chunk && ((unsigned char)source[chunk] & 0xc0) == 0x80) --chunk;
        }
        uint32_t written = 0;
        const NTSTATUS status = (NTSTATUS)wani_text_convert(WANI_UTF8_TO_UTF16, source, chunk,
            output ? (unsigned char*)output + *actual : NULL, output ? capacity - *actual : 0, &written);
        if (status) return status;
        if (written > UINT32_MAX - *actual) return STATUS_NAME_TOO_LONG;
        *actual += written;
        source += chunk;
        bytes -= chunk;
    }
    return STATUS_SUCCESS;
}

BOOLEAN WINAPI RtlCreateUnicodeString(UNICODE_STRING* target, const WCHAR* source)
{
    const SIZE_T units = wcslen(source) + 1;
    if (units > UINT16_MAX / sizeof(WCHAR)) return FALSE;
    WCHAR* copy = RtlAllocateHeap(GetProcessHeap(), 0, units * sizeof(WCHAR));
    if (!copy) return FALSE;
    memcpy(copy, source, units * sizeof(WCHAR));
    *target = (UNICODE_STRING){(units - 1) * sizeof(WCHAR), units * sizeof(WCHAR), copy};
    return TRUE;
}

LONG WINAPI RtlCompareUnicodeStrings(const WCHAR* left, SIZE_T left_units,
    const WCHAR* right, SIZE_T right_units, BOOLEAN insensitive)
{
    if (!insensitive) {
        const SIZE_T units = min(left_units, right_units);
        for (SIZE_T i = 0; i < units; ++i) if (left[i] != right[i]) return left[i] - right[i];
        return left_units > right_units ? 1 : left_units < right_units ? -1 : 0;
    }
    int32_t order;
    if (wani_text_compare(TRUE, left, left_units, right, right_units, &order)) __builtin_trap();
    return order;
}

BOOLEAN WINAPI RtlEqualUnicodeString(const UNICODE_STRING* left, const UNICODE_STRING* right, BOOLEAN insensitive)
{
    return left->Length == right->Length && !RtlCompareUnicodeStrings(left->Buffer,
        left->Length / 2, right->Buffer, right->Length / 2, insensitive);
}

NTSTATUS WINAPI RtlUpcaseUnicodeString(UNICODE_STRING* target, const UNICODE_STRING* source, BOOLEAN allocate)
{
    if (source->Length & 1) return STATUS_INVALID_PARAMETER;
    WCHAR* buffer = target->Buffer;
    if (allocate) {
        buffer = RtlAllocateHeap(GetProcessHeap(), 0, source->Length ? source->Length : sizeof(WCHAR));
        if (!buffer) return STATUS_NO_MEMORY;
    } else if (target->MaximumLength < source->Length) return STATUS_BUFFER_OVERFLOW;
    if (source->Length && !LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE,
        source->Buffer, source->Length / 2, buffer, source->Length / 2)) {
        if (allocate) RtlFreeHeap(GetProcessHeap(), 0, buffer);
        return STATUS_UNSUCCESSFUL;
    }
    target->Buffer = buffer;
    target->Length = source->Length;
    if (allocate) target->MaximumLength = source->Length;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlHashUnicodeString(const UNICODE_STRING* text, BOOLEAN insensitive, ULONG algorithm, ULONG* hash)
{
    if (!text || !hash || algorithm > HASH_STRING_ALGORITHM_X65599) return STATUS_INVALID_PARAMETER;
    UNICODE_STRING upper = {0};
    const UNICODE_STRING* source = text;
    if (insensitive) {
        const NTSTATUS status = RtlUpcaseUnicodeString(&upper, text, TRUE);
        if (status) return status;
        source = &upper;
    }
    ULONG result = 0;
    for (unsigned i = 0; i < source->Length / 2; ++i) result = result * 65599 + source->Buffer[i];
    RtlFreeUnicodeString(&upper);
    *hash = result;
    return STATUS_SUCCESS;
}

static int digit_value(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return -1;
}

NTSTATUS WINAPI RtlUnicodeStringToInteger(const UNICODE_STRING* text, ULONG base, ULONG* output)
{
    if (!output) return STATUS_ACCESS_VIOLATION;
    if (base && base != 2 && base != 8 && base != 10 && base != 16) return STATUS_INVALID_PARAMETER;
    const WCHAR* p = text->Buffer;
    unsigned remaining = text->Length / 2;
    while (remaining && *p <= ' ') { ++p; --remaining; }
    const BOOL negative = remaining && *p == '-';
    if (remaining && (*p == '+' || *p == '-')) { ++p; --remaining; }
    if (!base) {
        base = 10;
        if (remaining >= 2 && p[0] == '0' && (p[1] == 'b' || p[1] == 'o' || p[1] == 'x')) {
            base = p[1] == 'b' ? 2 : p[1] == 'o' ? 8 : 16;
            p += 2;
            remaining -= 2;
        }
    }
    ULONG value = 0;
    while (remaining--) {
        const int digit = digit_value(*p++);
        if (digit < 0 || (ULONG)digit >= base) break;
        value = value * base + digit;
    }
    *output = negative ? -value : value;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlGUIDFromString(UNICODE_STRING* text, GUID* output)
{
    if (text->Length != 38 * sizeof(WCHAR)) return STATUS_INVALID_PARAMETER;
    const WCHAR* source = text->Buffer;
    if (source[0] != '{' || source[37] != '}') return STATUS_INVALID_PARAMETER;
    const unsigned positions[] = {1, 3, 5, 7, 10, 12, 15, 17, 20, 22, 25, 27, 29, 31, 33, 35};
    const unsigned offsets[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    const unsigned separators[] = {9, 14, 19, 24};
    for (unsigned i = 0; i < ARRAYSIZE(separators); ++i)
        if (source[separators[i]] != '-') return STATUS_INVALID_PARAMETER;
    GUID value;
    for (unsigned i = 0; i < ARRAYSIZE(positions); ++i) {
        const int high = digit_value(source[positions[i]]), low = digit_value(source[positions[i] + 1]);
        if (high < 0 || high > 15 || low < 0 || low > 15) return STATUS_INVALID_PARAMETER;
        ((unsigned char*)&value)[offsets[i]] = (high << 4) | low;
    }
    *output = value;
    return STATUS_SUCCESS;
}

ULONG WINAPI RtlUniform(ULONG* seed)
{
    return *seed = ((ULONGLONG)*seed * 0x7fffffed + 0x7fffffc3) % 0x7fffffff;
}

