/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"
#include "nls-profile.h"

#include "wani-nls-data.h"

const wani_machine* wani_machine_profile(void)
{
    static wani_machine profile;
    static unsigned initialized;
    if (__atomic_load_n(&initialized, __ATOMIC_ACQUIRE) != 2) {
        unsigned expected = 0;
        if (__atomic_compare_exchange_n(&initialized, &expected, 1, FALSE, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE)) {
            wani_startup_block block;
            if (wani_startup_read(WANI_STARTUP_MACHINE, (char*)&profile, sizeof(profile), &block) ||
                block.bytes != sizeof(profile) || profile.version != WANI_MACHINE_VERSION) __builtin_trap();
            __atomic_store_n(&initialized, 2, __ATOMIC_RELEASE);
        } else {
            while (__atomic_load_n(&initialized, __ATOMIC_ACQUIRE) != 2) wani_thread_yield();
        }
    }
    return &profile;
}

void wani_nls_code_pages(unsigned* ansi, unsigned* oem)
{
    *ansi = WANI_ANSI_CODE_PAGE;
    *oem = WANI_OEM_CODE_PAGE;
}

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
#define WANI_NLS_CODE_PAGE(id) case id: return map_nls(c_##id##_data, sizeof(c_##id##_data), address, size);
#include "common/nls_code_pages.inc"
#undef WANI_NLS_CODE_PAGE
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
    if (!status) *locale = WANI_SYSTEM_LOCALE;
    return status;
}

NTSTATUS WINAPI NtQueryDefaultLocale(BOOLEAN user, LCID* locale)
{
    if (!locale) return STATUS_ACCESS_VIOLATION;
    *locale = user ? WANI_DEFAULT_LOCALE : WANI_SYSTEM_LOCALE;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryInstallUILanguage(LANGID* language)
{
    if (!language) return STATUS_ACCESS_VIOLATION;
    *language = wani_machine_profile()->ui_language;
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
        WCHAR locales[WANI_MACHINE_LOCALE_UNITS + 1];
    } MuiRegistryImage;
    MuiRegistryImage info = {
        .header = {[0] = 0x400, [1] = wani_machine_profile()->ui_language, [3] = 1,
            [6] = offsetof(MuiRegistryImage, language), [8] = offsetof(MuiRegistryImage, group),
            [10] = offsetof(MuiRegistryImage, fallback), [30] = 1000,
            [34] = offsetof(MuiRegistryImage, locales), [36] = sizeof(info.locales)},
        .language = {[0] = 0x88, [1] = 0x10004, [6] = wani_machine_profile()->ui_language,
            [7] = 0x10000 | wani_machine_profile()->ui_language},
        .group = {.header = {[0] = 0x78, [1] = 0x20004, [2] = 0x80028, [8] = 0x10000},
            .name = {0}},
        .fallback = {[0] = 0x1c, [1] = 0x10000},
        .locales = {0}
    };
    const WCHAR* ui_name = (const WCHAR*)wani_machine_profile()->ui_locale;
    memcpy(info.locales, ui_name, (wcslen(ui_name) + 1) * sizeof(WCHAR));
    memcpy(info.group.name, ui_name, (wcslen(ui_name) + 1) * sizeof(WCHAR));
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
    static const WCHAR none[] = L"";
    const WCHAR* language = (const WCHAR*)wani_machine_profile()->ui_locale;
    const ULONG language_bytes = (wcslen(language) + 1) * sizeof(WCHAR);
    const struct { const WCHAR* name; const void* data; ULONG size, type; } values[] = {
        {L"Kernel-MUI-Number-Allowed", &languages, sizeof(languages), REG_DWORD},
        {L"Kernel-MUI-Language-SKU", language, language_bytes, REG_SZ},
        {L"Kernel-MUI-Language-Allowed", language, language_bytes, REG_SZ},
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
