/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"
#include "nls-profile.h"

#include "wani-nls-data.h"

static NTSTATUS map_nls(const BYTE* data, SIZE_T bytes, void** address, SIZE_T* size)
{
    if (!address) return STATUS_ACCESS_VIOLATION;
    const LARGE_INTEGER maximum = {.QuadPart = bytes};
    const HANDLE process = NtCurrentProcess();
    HANDLE section;
    NTSTATUS status = NtCreateSection(&section, SECTION_MAP_READ | SECTION_MAP_WRITE,
        NULL, &maximum, PAGE_READWRITE, SEC_COMMIT, NULL);
    if (status) return status;
    void* view = NULL;
    SIZE_T length = 0;
    status = NtMapViewOfSection(section, process, &view, 0, 0, NULL, &length, ViewUnmap, 0, PAGE_READWRITE);
    if (!status) {
        memcpy(view, data, bytes);
        status = NtUnmapViewOfSection(process, view);
    }
    if (!status) {
        view = NULL;
        length = 0;
        status = NtMapViewOfSection(section, process, &view, 0, 0, NULL, &length, ViewUnmap, 0, PAGE_READONLY);
    }
    NtClose(section);
    if (!status) {
        *address = view;
        if (size) *size = length;
    }
    return status;
}

NTSTATUS WINAPI NtGetNlsSectionPtr(ULONG type, ULONG id, void* context, void** address, SIZE_T* size)
{
    enum { sort_keys = 9, upcase = 10, code_page = 11, normalization = 12, case_mapping = 14 };
    if (context) return STATUS_INVALID_PARAMETER_3;
    switch (type) {
#ifdef WANI_NATIVE_PE
    case sort_keys:
        return map_nls(sortdefault_data, sizeof(sortdefault_data), address, size);
#endif
    case upcase:
    case case_mapping:
        return map_nls(l_intl_data, sizeof(l_intl_data), address, size);
    case code_page:
        switch (id) {
        case WANI_ANSI_CODE_PAGE: return map_nls(c_1252_data, sizeof(c_1252_data), address, size);
        case WANI_OEM_CODE_PAGE: return map_nls(c_437_data, sizeof(c_437_data), address, size);
        case 936: return map_nls(c_936_data, sizeof(c_936_data), address, size);
        case 20127: return map_nls(c_20127_data, sizeof(c_20127_data), address, size);
        default: return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    case normalization:
        switch (id) {
        case 1: return map_nls(normnfc_data, sizeof(normnfc_data), address, size);
        case 2: return map_nls(normnfd_data, sizeof(normnfd_data), address, size);
        case 5: return map_nls(normnfkc_data, sizeof(normnfkc_data), address, size);
        case 6: return map_nls(normnfkd_data, sizeof(normnfkd_data), address, size);
        case 13: return map_nls(normidna_data, sizeof(normidna_data), address, size);
        default: return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    default:
        return STATUS_INVALID_PARAMETER_1;
    }
}

NTSTATUS WINAPI NtInitializeNlsFiles(void** address, LCID* locale, LARGE_INTEGER* reserved)
{
    if (!locale) return STATUS_ACCESS_VIOLATION;
    const NTSTATUS status = map_nls(locale_data, sizeof(locale_data), address, NULL);
    if (!status) *locale = WANI_DEFAULT_LOCALE;
    return status;
}

NTSTATUS WINAPI NtQueryDefaultLocale(BOOLEAN user, LCID* locale)
{
    if (!locale) return STATUS_ACCESS_VIOLATION;
    *locale = WANI_DEFAULT_LOCALE;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryInstallUILanguage(LANGID* language)
{
    if (!language) return STATUS_ACCESS_VIOLATION;
    *language = LANGIDFROMLCID(WANI_DEFAULT_LOCALE);
    return STATUS_SUCCESS;
}
NTSTATUS WINAPI NtQueryDefaultUILanguage(LANGID* language)
{
    return NtQueryInstallUILanguage(language);
}

NTSTATUS WINAPI NtIsUILanguageComitted(void)
{
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtGetMUIRegistryInfo(ULONG flags, ULONG* size, void* data)
{
    enum { query = 1, clear = 2, commit = 8 };
    /* The registry image uses offsets relative to its header. Keep one
     * installed language, one language group, and one available locale. */
    typedef struct {
        ULONG header[0xa8 / sizeof(ULONG)];
        ULONG language[0x88 / sizeof(ULONG)];
        struct {
            ULONG header[10];
            USHORT reserved;
            WCHAR name[39];
        } group;
        ULONG fallback[0x20 / sizeof(ULONG)];
        WCHAR locales[ARRAYSIZE(WANI_DEFAULT_LOCALE_NAME) + 1];
    } MuiRegistryImage;
    static const MuiRegistryImage info = {
        .header = {[0] = 0x400, [1] = WANI_DEFAULT_LOCALE, [3] = 1,
            [6] = offsetof(MuiRegistryImage, language), [8] = offsetof(MuiRegistryImage, group),
            [10] = offsetof(MuiRegistryImage, fallback), [30] = 1000,
            [34] = offsetof(MuiRegistryImage, locales), [36] = sizeof(info.locales)},
        .language = {[0] = 0x88, [1] = 0x10004, [6] = WANI_DEFAULT_LOCALE,
            [7] = 0x10000 | WANI_DEFAULT_LOCALE},
        .group = {.header = {[0] = 0x78, [1] = 0x20004, [2] = 0x80028, [8] = 0x10000},
            .name = WANI_DEFAULT_LOCALE_NAME},
        .fallback = {[0] = 0x1c, [1] = 0x10000},
        .locales = WANI_DEFAULT_LOCALE_NAME
    };
    if (flags & ~(query | clear | commit)) return STATUS_INVALID_PARAMETER;
    if (!(flags & query) && (flags & (clear | commit))) return STATUS_SUCCESS;
    if (!size) return STATUS_ACCESS_VIOLATION;
    const ULONG capacity = *size;
    *size = sizeof(info);
    if (!data) return capacity ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
    if (capacity < sizeof(info)) return STATUS_BUFFER_TOO_SMALL;
    memcpy(data, &info, sizeof(info));
    return STATUS_SUCCESS;
}

/* Expose the language profile of the guest. Keep host policy private. */
NTSTATUS WINAPI NtQueryLicenseValue(const UNICODE_STRING* name, ULONG* type, void* data, ULONG size, ULONG* required)
{
    static const ULONG languages = 1, server = 0;
    static const WCHAR language[] = L"en-US", none[] = L"";
    static const struct { const WCHAR* name; const void* data; ULONG size, type; } values[] = {
        {L"Kernel-MUI-Number-Allowed", &languages, sizeof(languages), REG_DWORD},
        {L"Kernel-MUI-Language-SKU", language, sizeof(language), REG_SZ},
        {L"Kernel-MUI-Language-Allowed", language, sizeof(language), REG_SZ},
        {L"Kernel-MUI-Language-Disallowed", none, sizeof(none), REG_SZ},
        {L"TerminalServices-RemoteConnectionManager-AllowAppServerMode", &server, sizeof(server), REG_DWORD},
    };
    if (!name || !required || !name->Buffer || !name->Length || (name->Length & 1) ||
        name->Length > name->MaximumLength || (!data && size)) return STATUS_INVALID_PARAMETER;
    for (unsigned i = 0; i < ARRAYSIZE(values); ++i) {
        UNICODE_STRING candidate;
        RtlInitUnicodeString(&candidate, values[i].name);
        if (!RtlEqualUnicodeString(name, &candidate, TRUE)) continue;
        *required = values[i].size;
        if (size < *required) return STATUS_BUFFER_TOO_SMALL;
        if (type) *type = values[i].type;
        memcpy(data, values[i].data, values[i].size);
        return STATUS_SUCCESS;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}
