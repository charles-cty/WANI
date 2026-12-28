/* SPDX-License-Identifier: Apache-2.0 */
/* Included after the local PE resource reader. All cached views are data files;
 * their imports, TLS callbacks and entry points are never executed. */
typedef struct MuiConfig {
    DWORD signature, size, version, path_type, file_type, attributes, fallback_location;
    BYTE service_checksum[16], checksum[16];
    DWORD reserved[2], path_offset, path_bytes, reserved2[2];
    DWORD main_names_offset, main_names_bytes, main_ids_offset, main_ids_bytes;
    DWORD mui_names_offset, mui_names_bytes, mui_ids_offset, mui_ids_bytes;
    DWORD language_offset, language_bytes, fallback_offset, fallback_bytes;
} MuiConfig;
_Static_assert(sizeof(MuiConfig) == 0x84, "MUI resource configuration layout");

typedef struct MuiImage {
    struct MuiImage* next;
    HMODULE owner, data;
    SIZE_T bytes;
    WCHAR language[LOCALE_NAME_MAX_LENGTH];
} MuiImage;
static MuiImage* mui_images;

static BOOL mui_range(DWORD offset, DWORD bytes, DWORD size)
{
    return offset <= size && bytes <= size - offset;
}

static BOOL mui_string(const MuiConfig* config, DWORD offset, DWORD bytes)
{
    if (!bytes) return offset == 0;
    if (offset < sizeof(*config) || (offset & 1) || (bytes & 1) ||
        !mui_range(offset, bytes, config->size)) return FALSE;
    const WCHAR* text = (const void*)((const BYTE*)config + offset);
    return !text[bytes / sizeof(WCHAR) - 1];
}

static const MuiConfig* mui_config(HMODULE module)
{
    const LDR_RESOURCE_INFO info = {(ULONG_PTR)L"MUI", 1, 0};
    const IMAGE_RESOURCE_DATA_ENTRY* entry;
    if (resource_lookup(module, &info, 3, FALSE, (const void**)&entry)) return NULL;
    const MuiConfig* config = image_rva(module, entry->OffsetToData, entry->Size);
    if (!config || entry->Size < sizeof(*config) || config->signature != 0xfecdfecd ||
        config->version != 0x10000 || config->size < sizeof(*config) || config->size > entry->Size ||
        config->path_type || config->path_bytes) return NULL;
    if (!mui_string(config, config->main_names_offset, config->main_names_bytes) ||
        !mui_string(config, config->mui_names_offset, config->mui_names_bytes) ||
        !mui_string(config, config->language_offset, config->language_bytes) ||
        !mui_string(config, config->fallback_offset, config->fallback_bytes)) return NULL;
    if ((config->main_ids_bytes & 3) || (config->mui_ids_bytes & 3) ||
        (config->main_ids_offset & 3) || (config->mui_ids_offset & 3) ||
        !mui_range(config->main_ids_offset, config->main_ids_bytes, config->size) ||
        !mui_range(config->mui_ids_offset, config->mui_ids_bytes, config->size) ||
        (config->main_ids_bytes && config->main_ids_offset < sizeof(*config)) ||
        (config->mui_ids_bytes && config->mui_ids_offset < sizeof(*config))) return NULL;
    return config;
}

static BOOL mui_type(const MuiConfig* config, ULONG_PTR type)
{
    if (type <= UINT16_MAX) {
        const DWORD* ids = (const void*)((const BYTE*)config + config->mui_ids_offset);
        for (DWORD i = 0; i < config->mui_ids_bytes / sizeof(*ids); ++i)
            if (ids[i] == type) return TRUE;
    } else {
        const WCHAR* names = (const void*)((const BYTE*)config + config->mui_names_offset);
        const DWORD units = config->mui_names_bytes / sizeof(WCHAR);
        for (DWORD i = 0; i < units && names[i];) {
            if (!wcsicmp(names + i, (const WCHAR*)type)) return TRUE;
            i += wcslen(names + i) + 1;
        }
    }
    return FALSE;
}

static BOOL mui_language_name(const WCHAR* name)
{
    SIZE_T length = 0;
    for (; name[length]; ++length) {
        const WCHAR c = name[length];
        if (length >= LOCALE_NAME_MAX_LENGTH - 1 ||
            !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-')) return FALSE;
    }
    return length != 0;
}

/* Validate file offsets before the raw PE view reaches the resource reader. */
static BOOL mui_valid_image(void* data, SIZE_T bytes)
{
    if (bytes < sizeof(IMAGE_DOS_HEADER)) return FALSE;
    const IMAGE_DOS_HEADER* dos = data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < sizeof(*dos) ||
        (SIZE_T)dos->e_lfanew > bytes || bytes - dos->e_lfanew < sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER)) return FALSE;
    const IMAGE_NT_HEADERS* nt = (const void*)((BYTE*)data + dos->e_lfanew);
    const SIZE_T optional = dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.SizeOfOptionalHeader > bytes - optional ||
        nt->FileHeader.SizeOfOptionalHeader < sizeof(WORD)) return FALSE;
    const IMAGE_DATA_DIRECTORY* resources;
    DWORD image_bytes, headers;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const IMAGE_OPTIONAL_HEADER64* header = (const void*)&nt->OptionalHeader;
        if (nt->FileHeader.SizeOfOptionalHeader < sizeof(*header) || header->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_RESOURCE)
            return FALSE;
        resources = &header->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
        image_bytes = header->SizeOfImage;
        headers = header->SizeOfHeaders;
    } else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        const IMAGE_OPTIONAL_HEADER32* header = (const void*)&nt->OptionalHeader;
        if (nt->FileHeader.SizeOfOptionalHeader < sizeof(*header) || header->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_RESOURCE)
            return FALSE;
        resources = &header->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
        image_bytes = header->SizeOfImage;
        headers = header->SizeOfHeaders;
    } else return FALSE;
    const SIZE_T section_offset = optional + nt->FileHeader.SizeOfOptionalHeader;
    const SIZE_T section_bytes = (SIZE_T)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!image_bytes || image_bytes > WANI_MAX_MEMORY_BYTES || headers > bytes || headers > image_bytes ||
        section_bytes > bytes - section_offset || section_offset + section_bytes > headers ||
        !resources->Size || !mui_range(resources->VirtualAddress, resources->Size, image_bytes)) return FALSE;
    const IMAGE_SECTION_HEADER* sections = (const void*)((BYTE*)data + section_offset);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER* section = sections + i;
        if (section->PointerToRawData > bytes || section->SizeOfRawData > bytes - section->PointerToRawData ||
            !mui_range(section->VirtualAddress, max(section->Misc.VirtualSize, section->SizeOfRawData), image_bytes)) return FALSE;
    }
    return TRUE;
}

static HMODULE mui_open(HMODULE owner, const WCHAR* language, const MuiConfig* main)
{
    if (!mui_language_name(language)) return NULL;
    for (MuiImage* item = mui_images; item; item = item->next)
        if (item->owner == owner && !wcsicmp(item->language, language)) return item->data;
    LDR_DATA_TABLE_ENTRY* module;
    if (LdrFindEntryForAddress((void*)((uintptr_t)owner & ~(uintptr_t)3), &module)) return NULL;
    const UNICODE_STRING* name = &module->FullDllName;
    const SIZE_T units = name->Length / sizeof(WCHAR), language_units = wcslen(language);
    SIZE_T base = 0;
    for (SIZE_T i = 0; i < units; ++i) if (name->Buffer[i] == '\\' || name->Buffer[i] == '/') base = i + 1;
    if (!base || units + language_units + 6 > 32767) return NULL;
    WCHAR* path = RtlAllocateHeap(GetProcessHeap(), 0, (units + language_units + 6) * sizeof(WCHAR));
    if (!path) return NULL;
    memcpy(path, name->Buffer, base * sizeof(WCHAR));
    memcpy(path + base, language, language_units * sizeof(WCHAR));
    path[base + language_units] = '\\';
    memcpy(path + base + language_units + 1, name->Buffer + base, (units - base) * sizeof(WCHAR));
    memcpy(path + units + language_units + 1, L".mui", 5 * sizeof(WCHAR));
    const HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, 0, NULL);
    RtlFreeHeap(GetProcessHeap(), 0, path);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    void* data = NULL;
    SIZE_T bytes = 0;
    const NTSTATUS status = wani_activation_read_file(file, &data, &bytes);
    CloseHandle(file);
    if (status) return NULL;
    HMODULE image = (HMODULE)((uintptr_t)data | 1);
    const MuiConfig* config = mui_valid_image(data, bytes) ? mui_config(image) : NULL;
    if (!config || !(config->file_type & 2) ||
        memcmp(config->checksum, main->checksum, sizeof(config->checksum)) ||
        !config->language_bytes || wcsicmp((const WCHAR*)((const BYTE*)config + config->language_offset), language)) {
        RtlFreeHeap(GetProcessHeap(), 0, data);
        return NULL;
    }
    MuiImage* item = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*item));
    if (!item) { RtlFreeHeap(GetProcessHeap(), 0, data); return NULL; }
    item->owner = owner;
    item->data = image;
    item->bytes = bytes;
    memcpy(item->language, language, (language_units + 1) * sizeof(WCHAR));
    item->next = mui_images;
    mui_images = item;
    return image;
}

static NTSTATUS mui_try(HMODULE owner, const MuiConfig* config, const WCHAR* language,
    const LDR_RESOURCE_INFO* info, ULONG levels, BOOL directory, const void** output)
{
    HMODULE image = mui_open(owner, language, config);
    return image ? resource_lookup(image, info, levels, directory, output) : STATUS_RESOURCE_LANG_NOT_FOUND;
}

static NTSTATUS mui_lookup(HMODULE module, const LDR_RESOURCE_INFO* info, ULONG levels,
    BOOL directory, const void** output)
{
    if (levels > 3 || !output || (levels && !info)) return STATUS_INVALID_PARAMETER;
    RtlEnterCriticalSection(&loader_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &loader_lock;
    const DWORD saved_error = GetLastError();
    const MuiConfig* config = levels ? mui_config(module) : NULL;
    NTSTATUS status = STATUS_RESOURCE_LANG_NOT_FOUND;
    if (config && (config->file_type & 1) && mui_type(config, info->Type)) {
        WCHAR language[LOCALE_NAME_MAX_LENGTH];
        if (levels == 3 && PRIMARYLANGID(info->Language)) {
            if (LCIDToLocaleName(info->Language, language, ARRAYSIZE(language), LOCALE_ALLOW_NEUTRAL_NAMES))
                status = mui_try(module, config, language, info, levels, directory, output);
        } else {
#ifdef WANI_NATIVE_PE
            ULONG count = 0, units = 0;
            const DWORD flags = MUI_LANGUAGE_NAME | MUI_UI_FALLBACK;
            NTSTATUS query = RtlGetThreadPreferredUILanguages(flags, &count, NULL, &units);
            if ((!query || query == STATUS_BUFFER_TOO_SMALL) && units && units <= 32767) {
                WCHAR* languages = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, (units + 1) * sizeof(WCHAR));
                if (languages && !RtlGetThreadPreferredUILanguages(flags, &count, languages, &units)) {
                    for (ULONG i = 0; i < units && languages[i] && status; i += wcslen(languages + i) + 1)
                        status = mui_try(module, config, languages + i, info, levels, directory, output);
                }
                RtlFreeHeap(GetProcessHeap(), 0, languages);
            }
#else
            if (LCIDToLocaleName(GetUserDefaultLangID(), language, ARRAYSIZE(language), 0))
                status = mui_try(module, config, language, info, levels, directory, output);
#endif
            if (status && config->fallback_bytes)
                status = mui_try(module, config, (const WCHAR*)((const BYTE*)config + config->fallback_offset),
                    info, levels, directory, output);
        }
    }
    if (status) status = resource_lookup(module, info, levels, directory, output);
    SetLastError(saved_error);
    return status;
}

static HMODULE mui_resource_owner(HMODULE module, const IMAGE_RESOURCE_DATA_ENTRY* entry)
{
    for (MuiImage* item = mui_images; item; item = item->next) {
        if (item->owner != module) continue;
        const uintptr_t offset = (uintptr_t)entry - ((uintptr_t)item->data & ~(uintptr_t)3);
        if (offset <= item->bytes && sizeof(*entry) <= item->bytes - offset) return item->data;
    }
    return module;
}

static void mui_forget(HMODULE module)
{
    MuiImage** link = &mui_images;
    while (*link) {
        MuiImage* item = *link;
        if (item->owner != module) { link = &item->next; continue; }
        *link = item->next;
        RtlFreeHeap(GetProcessHeap(), 0, (void*)((uintptr_t)item->data & ~(uintptr_t)3));
        RtlFreeHeap(GetProcessHeap(), 0, item);
    }
}
