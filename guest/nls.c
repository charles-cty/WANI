/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include "nls-profile.h"
#include "common/text_service.h"
#include <wchar.h>

static int text_call(wani_text_request, const WCHAR*, const void*, const void*, void*, uint32_t, uint32_t*);

static int text_call(wani_text_request request, const WCHAR* locale, const void* source,
    const void* other, void* output, uint32_t capacity, uint32_t* detail)
{
    if (locale) request.locale_units = wcslen(locale) + 1;
    const uint64_t bytes = sizeof(request) + (uint64_t)request.locale_units * 2 +
        request.source_bytes + request.other_bytes;
    if (request.locale_units > LOCALE_NAME_MAX_LENGTH || bytes > WANI_MAX_TRANSFER_BYTES ||
        capacity > WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_result)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned char* input = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)bytes);
    if (!input) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    memcpy(input, &request, sizeof(request));
    unsigned char* next = input + sizeof(request);
    if (request.locale_units) memcpy(next, locale, request.locale_units * 2);
    next += request.locale_units * 2;
    if (request.source_bytes) memcpy(next, source, request.source_bytes);
    next += request.source_bytes;
    if (request.other_bytes) memcpy(next, other, request.other_bytes);
    wani_text_result result = {0};
    const NTSTATUS status = wani_text_service(input, (uint32_t)bytes, output, capacity, &result);
    RtlFreeHeap(GetProcessHeap(), 0, input);
    if (status) { set_ntstatus(status); return 0; }
    if (result.error) SetLastError(result.error);
    if (detail) *detail = result.detail;
    return (int)result.value;
}

static uint32_t wide_bytes(const WCHAR* text, int units)
{
    if (units == -1 && text) return (wcslen(text) + 1) * sizeof(WCHAR);
    return units > 0 ? (uint32_t)units * sizeof(WCHAR) : 0;
}

static UINT resolve_code_page(UINT page)
{
    if (page == CP_ACP) return GetACP();
    if (page == CP_THREAD_ACP) {
        DWORD thread_page = 0;
        if (!GetLocaleInfoW(GetThreadLocale(), LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER | LOCALE_NOUSEROVERRIDE,
            (WCHAR*)&thread_page, sizeof(thread_page) / sizeof(WCHAR))) return 0;
        return thread_page ? thread_page : GetACP();
    }
    if (page == CP_OEMCP) return GetOEMCP();
    return page;
}

static LCID resolve_locale(LCID locale)
{
    return locale == LOCALE_USER_DEFAULT ? WANI_DEFAULT_LOCALE : locale == LOCALE_SYSTEM_DEFAULT ? WANI_SYSTEM_LOCALE : locale;
}

static const WCHAR* resolve_locale_name(const WCHAR* locale)
{
    return !locale ? WANI_DEFAULT_LOCALE_NAME : !wcscmp(locale, LOCALE_NAME_SYSTEM_DEFAULT) ? WANI_SYSTEM_LOCALE_NAME : locale;
}

BOOLEAN WINAPI RtlIsTextUnicode(const void* source, INT bytes, INT* flags)
{
    if (bytes < 0) return FALSE;
    const DWORD saved = GetLastError();
    const unsigned sample = bytes > 512 ? 512 + (bytes & 1) : bytes;
    const wani_text_request request = {.operation = WANI_TEXT_UNICODE_TEST,
        .flags = flags ? (uint32_t)*flags : UINT32_MAX, .source_bytes = sample};
    uint32_t detail = 0;
    const BOOLEAN result = !!text_call(request, NULL, source, NULL, NULL, 0, &detail);
    if (flags) *flags = (INT)detail;
    SetLastError(saved);
    return result;
}

DWORD wani_system_message(DWORD module, DWORD id, DWORD language, WCHAR* output, DWORD capacity)
{
    const wani_text_request request = {.operation = WANI_TEXT_SYSTEM_MESSAGE, .flags = module, .id = id, .argument = language};
    return text_call(request, NULL, NULL, NULL, output, capacity * sizeof(WCHAR), NULL);
}

void WINAPI OutputDebugStringW(const WCHAR* text)
{
    const DWORD saved = GetLastError();
    const SIZE_T units = text ? wcslen(text) : 0;
    if (units < (WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_request)) / sizeof(WCHAR)) {
        const wani_text_request request = {.operation = WANI_TEXT_DEBUG_OUTPUT,
            .source_bytes = (units + 1) * sizeof(WCHAR)};
        text_call(request, NULL, text ? text : L"", NULL, NULL, 0, NULL);
    }
    SetLastError(saved);
}

void WINAPI OutputDebugStringA(const char* text)
{
    const DWORD saved = GetLastError();
    WCHAR* wide = NULL;
    if (text) {
        const int units = MultiByteToWideChar(CP_ACP, 0, text, -1, NULL, 0);
        if (units > 0 && units <= (int)(WANI_MAX_TRANSFER_BYTES / sizeof(WCHAR))) {
            wide = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)units * sizeof(WCHAR));
            if (wide && !MultiByteToWideChar(CP_ACP, 0, text, -1, wide, units)) {
                RtlFreeHeap(GetProcessHeap(), 0, wide);
                wide = NULL;
            }
        }
    }
    if (!text || wide) OutputDebugStringW(wide);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    SetLastError(saved);
}

void WINAPI DebugBreak(void) { RaiseException(EXCEPTION_BREAKPOINT, 0, 0, NULL); }

int WINAPI MultiByteToWideChar(UINT page, DWORD flags, const char* source, int bytes, WCHAR* output, int capacity)
{
    if (!source || bytes < -1 || !bytes || capacity < 0 ||
        (capacity && (!output || (const void*)source == (void*)output))) {
        SetLastError(ERROR_INVALID_PARAMETER); return 0;
    }
    const wani_text_request request = {.operation = WANI_TEXT_DECODE, .flags = flags, .id = resolve_code_page(page),
        .source_bytes = bytes == -1 ? strlen(source) + 1 : (uint32_t)bytes};
    return text_call(request, NULL, source, NULL, output, (uint32_t)capacity * 2, NULL);
}

int WINAPI WideCharToMultiByte(UINT page, DWORD flags, const WCHAR* source, int units,
    char* output, int capacity, const char* fallback, BOOL* used_default)
{
    if (!source || units < -1 || !units || capacity < 0 ||
        (capacity && (!output || (const void*)source == (void*)output))) {
        SetLastError(ERROR_INVALID_PARAMETER); return 0;
    }
    const uint32_t marker = 0;
    uint32_t detail = 0;
    const wani_text_request request = {.operation = WANI_TEXT_ENCODE, .flags = flags, .id = resolve_code_page(page),
        .argument = fallback ? 0x100u | (unsigned char)*fallback : 0,
        .source_bytes = wide_bytes(source, units), .other_bytes = used_default ? sizeof(marker) : 0};
    const int result = text_call(request, NULL, source, &marker, output, capacity, &detail);
    if (used_default) *used_default = detail;
    return result;
}

BOOL WINAPI GetCPInfo(UINT page, CPINFO* info)
{
    if (!info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const wani_text_request request = {.operation = WANI_TEXT_CP_INFO, .id = resolve_code_page(page)};
    return text_call(request, NULL, NULL, NULL, info, sizeof(*info), NULL);
}

BOOL WINAPI IsDBCSLeadByteEx(UINT page, BYTE value)
{
    CPINFO info;
    if (!GetCPInfo(page, &info)) return FALSE;
    for (unsigned i = 0; i + 1 < sizeof(info.LeadByte) && info.LeadByte[i]; i += 2)
        if (value >= info.LeadByte[i] && value <= info.LeadByte[i + 1]) return TRUE;
    return FALSE;
}

BOOL WINAPI IsDBCSLeadByte(BYTE value)
{
    return IsDBCSLeadByteEx(CP_ACP, value);
}

BOOL WINAPI IsCharAlphaW(WCHAR value)
{
    WORD flags;
    return GetStringTypeW(CT_CTYPE1, &value, 1, &flags) && (flags & C1_ALPHA);
}

UINT WINAPI GetACP(void)
{
#ifdef WANI_NATIVE_PE
    const USHORT* table = NtCurrentTeb()->Peb->AnsiCodePageData;
    if (table) return table[1];
#endif
    return WANI_ANSI_CODE_PAGE;
}
UINT WINAPI GetOEMCP(void)
{
#ifdef WANI_NATIVE_PE
    const USHORT* table = NtCurrentTeb()->Peb->OemCodePageData;
    if (table) return table[1];
#endif
    return WANI_OEM_CODE_PAGE;
}
BOOL WINAPI IsValidCodePage(UINT page) { CPINFO info; return GetCPInfo(page, &info); }
BOOL WINAPI IsValidLocaleName(const WCHAR* locale) { return LocaleNameToLCID(locale, LOCALE_ALLOW_NEUTRAL_NAMES) != 0; }

BOOL WINAPI GetStringTypeExA(LCID locale, DWORD flags, const char* source, int bytes, WORD* output)
{
    if (!source || !output || bytes < -1 || !bytes) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const uint32_t length = bytes == -1 ? strlen(source) + 1 : (uint32_t)bytes;
    const wani_text_request request = {.operation = WANI_TEXT_CLASSIFY_ANSI, .flags = flags, .id = resolve_locale(locale),
        .source_bytes = length};
    return text_call(request, NULL, source, NULL, output, length * 2, NULL);
}

int WINAPI GetLocaleInfoEx(const WCHAR* locale, LCTYPE flags, WCHAR* output, int capacity)
{
    if (capacity < 0 || (!output && capacity)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    const wani_text_request request = {.operation = WANI_TEXT_LOCALE_INFO, .flags = flags};
    return text_call(request, resolve_locale_name(locale), NULL, NULL, output, (uint32_t)capacity * 2, NULL);
}

int WINAPI GetLocaleInfoW(LCID locale, LCTYPE flags, WCHAR* output, int capacity)
{
    if (capacity < 0 || (!output && capacity)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    const wani_text_request request = {.operation = WANI_TEXT_LOCALE_INFO, .flags = flags, .id = resolve_locale(locale)};
    return text_call(request, NULL, NULL, NULL, output, (uint32_t)capacity * 2, NULL);
}

LCID WINAPI LocaleNameToLCID(const WCHAR* locale, DWORD flags)
{
    const wani_text_request request = {.operation = WANI_TEXT_LOCALE_ID, .flags = flags};
    return text_call(request, resolve_locale_name(locale), NULL, NULL, NULL, 0, NULL);
}

int WINAPI LCIDToLocaleName(LCID locale, WCHAR* output, int capacity, DWORD flags)
{
    if (capacity < 0 || (!output && capacity)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    const wani_text_request request = {.operation = WANI_TEXT_LOCALE_NAME, .flags = flags, .id = resolve_locale(locale)};
    return text_call(request, NULL, NULL, NULL, output, (uint32_t)capacity * 2, NULL);
}

static int default_locale(const WCHAR* name, WCHAR* output, int capacity)
{
    if (capacity < 0 || (!output && capacity)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    const int units = wcslen(name) + 1;
    if (capacity && capacity < units) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (capacity) memcpy(output, name, units * sizeof(WCHAR));
    return units;
}
int WINAPI GetUserDefaultLocaleName(WCHAR* output, int capacity) { return default_locale(WANI_DEFAULT_LOCALE_NAME, output, capacity); }
int WINAPI GetSystemDefaultLocaleName(WCHAR* output, int capacity) { return default_locale(WANI_SYSTEM_LOCALE_NAME, output, capacity); }
LCID WINAPI GetUserDefaultLCID(void) { return WANI_DEFAULT_LOCALE; }
LCID WINAPI GetSystemDefaultLCID(void) { return WANI_SYSTEM_LOCALE; }
LCID WINAPI GetThreadLocale(void)
{
    return NtCurrentTeb()->CurrentLocale ? NtCurrentTeb()->CurrentLocale : WANI_DEFAULT_LOCALE;
}
BOOL WINAPI SetThreadLocale(LCID locale)
{
    WCHAR name[LOCALE_NAME_MAX_LENGTH];
    locale = resolve_locale(locale);
    if (!LCIDToLocaleName(locale, name, ARRAYSIZE(name), 0)) return FALSE;
    NtCurrentTeb()->CurrentLocale = locale;
    return TRUE;
}
LANGID WINAPI GetUserDefaultLangID(void) { return LANGIDFROMLCID(GetUserDefaultLCID()); }
LANGID WINAPI GetSystemDefaultLangID(void) { return LANGIDFROMLCID(GetSystemDefaultLCID()); }
LANGID WINAPI GetUserDefaultUILanguage(void) { return wani_machine_profile()->ui_language; }
LANGID WINAPI GetSystemDefaultUILanguage(void) { return wani_machine_profile()->ui_language; }

BOOL WINAPI EnumSystemLocalesEx(LOCALE_ENUMPROCEX callback, DWORD flags, LPARAM context, void* reserved)
{
    if (!callback || reserved) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const uint32_t capacity = WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_result);
    unsigned char* names = RtlAllocateHeap(GetProcessHeap(), 0, capacity);
    if (!names) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    const wani_text_request request = {.operation = WANI_TEXT_ENUM_LOCALES, .flags = flags};
    uint32_t bytes = 0;
    const BOOL success = text_call(request, NULL, NULL, NULL, names, capacity, &bytes);
    if (success) {
        uint32_t offset = 0;
        while (offset < bytes) {
            wani_locale_entry entry;
            memcpy(&entry, names + offset, sizeof(entry));
            WCHAR* name = (WCHAR*)(names + offset + sizeof(entry));
            if (!callback(name, entry.flags, context)) break;
            offset += sizeof(entry) + entry.units * 2;
        }
    }
    RtlFreeHeap(GetProcessHeap(), 0, names);
    return success;
}

int WINAPI LCMapStringEx(const WCHAR* locale, DWORD flags, const WCHAR* source, int units,
    WCHAR* output, int capacity, NLSVERSIONINFO* version, void* reserved, LPARAM sort)
{
    if (!source || units < -1 || capacity < 0 || (!output && capacity) || version || reserved || sort) {
        SetLastError(ERROR_INVALID_PARAMETER); return 0;
    }
    const wani_text_request request = {.operation = WANI_TEXT_MAP, .flags = flags,
        .source_bytes = wide_bytes(source, units)};
    return text_call(request, resolve_locale_name(locale), source, NULL, output,
        (uint32_t)capacity * (flags & LCMAP_SORTKEY ? 1 : 2), NULL);
}

int WINAPI LCMapStringW(LCID locale, DWORD flags, const WCHAR* source, int units, WCHAR* output, int capacity)
{
    if (!source || units < -1 || capacity < 0 || (!output && capacity)) {
        SetLastError(ERROR_INVALID_PARAMETER); return 0;
    }
    const wani_text_request request = {.operation = WANI_TEXT_MAP, .flags = flags, .id = resolve_locale(locale),
        .source_bytes = wide_bytes(source, units)};
    return text_call(request, NULL, source, NULL, output,
        (uint32_t)capacity * (flags & LCMAP_SORTKEY ? 1 : 2), NULL);
}

int WINAPI CompareStringEx(const WCHAR* locale, DWORD flags, const WCHAR* left, int left_units,
    const WCHAR* right, int right_units, NLSVERSIONINFO* version, void* reserved, LPARAM sort)
{
    if (!left || !right || left_units < -1 || right_units < -1 || version || reserved || sort) {
        SetLastError(ERROR_INVALID_PARAMETER); return 0;
    }
    const wani_text_request request = {.operation = WANI_TEXT_COMPARE, .flags = flags,
        .source_bytes = wide_bytes(left, left_units), .other_bytes = wide_bytes(right, right_units)};
    return text_call(request, resolve_locale_name(locale), left, right, NULL, 0, NULL);
}

int WINAPI CompareStringA(LCID locale, DWORD flags, const char* left, int left_bytes,
    const char* right, int right_bytes)
{
    if (!left || !right) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    const wani_text_request request = {.operation = WANI_TEXT_COMPARE_ANSI, .flags = flags, .id = resolve_locale(locale),
        .source_bytes = left_bytes < 0 ? strlen(left) : (uint32_t)left_bytes,
        .other_bytes = right_bytes < 0 ? strlen(right) : (uint32_t)right_bytes};
    return text_call(request, NULL, left, right, NULL, 0, NULL);
}

int WINAPI CompareStringW(LCID locale, DWORD flags, const WCHAR* left, int left_units,
    const WCHAR* right, int right_units)
{
    if (!left || !right || left_units < -1 || right_units < -1) {
        SetLastError(ERROR_INVALID_PARAMETER); return 0;
    }
    const wani_text_request request = {.operation = WANI_TEXT_COMPARE, .flags = flags, .id = resolve_locale(locale),
        .source_bytes = wide_bytes(left, left_units), .other_bytes = wide_bytes(right, right_units)};
    return text_call(request, NULL, left, right, NULL, 0, NULL);
}

BOOL WINAPI GetStringTypeW(DWORD flags, const WCHAR* source, int units, WORD* output)
{
    if (!source || !output || units < -1) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const uint32_t bytes = wide_bytes(source, units);
    const wani_text_request request = {.operation = WANI_TEXT_CLASSIFY, .flags = flags, .source_bytes = bytes};
    return text_call(request, NULL, source, NULL, output, bytes, NULL);
}

int WINAPI GetLocaleInfoA(LCID locale, LCTYPE flags, char* output, int capacity)
{
    if (capacity < 0 || (!output && capacity)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if ((flags & LOCALE_RETURN_NUMBER) || (flags & 0xffffu) == LOCALE_FONTSIGNATURE) {
        if (capacity && capacity < 4) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        const int value = GetLocaleInfoW(locale, flags, (WCHAR*)output, capacity / 2);
        return value ? value * 2 : 0;
    }
    const int units = GetLocaleInfoW(locale, flags, NULL, 0);
    if (!units) return 0;
    WCHAR* wide = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)units * 2);
    if (!wide) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    int result = GetLocaleInfoW(locale, flags, wide, units);
    DWORD page = GetACP();
    if (!(flags & LOCALE_USE_CP_ACP)) {
        DWORD locale_page = 0;
        if (!GetLocaleInfoW(locale, LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER | LOCALE_NOUSEROVERRIDE,
            (WCHAR*)&locale_page, sizeof(locale_page) / sizeof(WCHAR))) result = 0;
        else if (locale_page) page = locale_page;
    }
    if (result) result = WideCharToMultiByte(page, 0, wide, units, output, capacity, NULL, NULL);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    return result;
}
