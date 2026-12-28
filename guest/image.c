/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "pe.h"
#include "winnls.h"

typedef struct GuestImage {
    struct GuestImage* next;
    LDR_DATA_TABLE_ENTRY entry;
} GuestImage;
static GuestImage* images;
static PEB_LDR_DATA loader;
static LDR_DATA_TABLE_ENTRY application_image;
static RTL_CRITICAL_SECTION loader_lock = {.LockCount = -1};
static void mui_forget(HMODULE module);

NTSTATUS wani_activation_read_file(HANDLE file, void** output, SIZE_T* bytes)
{
    FILE_STANDARD_INFORMATION info;
    IO_STATUS_BLOCK io;
    NTSTATUS status = NtQueryInformationFile(file, &io, &info, sizeof(info), FileStandardInformation);
    if (status) return status;
    if (info.EndOfFile.QuadPart <= 0) return STATUS_INVALID_IMAGE_FORMAT;
    if (info.EndOfFile.QuadPart > WANI_MAX_MEMORY_BYTES) return STATUS_QUOTA_EXCEEDED;
    const SIZE_T length = (SIZE_T)info.EndOfFile.QuadPart;
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, length);
    if (!data) return STATUS_NO_MEMORY;
    SIZE_T completed = 0;
    while (completed < length) {
        LARGE_INTEGER offset = {.QuadPart = completed};
        const ULONG count = min(length - completed, WANI_MAX_TRANSFER_BYTES);
        status = NtReadFile(file, NULL, NULL, NULL, &io, data + completed, count, &offset, NULL);
        if (status || !io.Information) {
            RtlFreeHeap(GetProcessHeap(), 0, data);
            return status ? status : STATUS_END_OF_FILE;
        }
        completed += io.Information;
    }
    *output = data;
    *bytes = length;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI LdrLockLoaderLock(ULONG flags, ULONG* disposition, ULONG_PTR* cookie)
{
    if ((flags & ~3u) || !cookie) return STATUS_INVALID_PARAMETER;
    *cookie = 0;
    if (flags & 2) {
        if (!RtlTryEnterCriticalSection(&loader_lock)) {
            if (disposition) *disposition = 2;
            return STATUS_SUCCESS;
        }
    } else RtlEnterCriticalSection(&loader_lock);
    *cookie = GetCurrentThreadId();
    if (disposition) *disposition = 1;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI LdrUnlockLoaderLock(ULONG flags, ULONG_PTR cookie)
{
    if ((flags & ~1u) || cookie != GetCurrentThreadId() ||
        loader_lock.OwningThread != ULongToHandle(GetCurrentThreadId())) return STATUS_INVALID_PARAMETER;
    return RtlLeaveCriticalSection(&loader_lock);
}

NTSTATUS WINAPI LdrFindEntryForAddress(const void* address, LDR_DATA_TABLE_ENTRY** result)
{
    RtlEnterCriticalSection(&loader_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &loader_lock;
    const uintptr_t pointer = (uintptr_t)(address ? address : GetModuleHandleW(NULL));
    for (GuestImage* image = images; image; image = image->next) {
        const uintptr_t base = (uintptr_t)image->entry.DllBase;
        if (pointer >= base && pointer - base < image->entry.SizeOfImage) {
            *result = &image->entry;
            return STATUS_SUCCESS;
        }
    }
    if (!address || address == GetModuleHandleW(NULL)) {
        if (!application_image.FullDllName.Buffer) {
            WCHAR name[4096], path[4096];
            const DWORD units = GetModuleFileNameW(NULL, name, ARRAYSIZE(name));
            if (!units || units >= ARRAYSIZE(name)) return STATUS_NAME_TOO_LONG;
            WCHAR* base = name;
            for (WCHAR* p = name; *p; ++p) if (*p == '/' || *p == '\\') base = p + 1;
            const ULONG bytes = RtlGetFullPathName_U(base, sizeof(path), path, NULL);
            if (!bytes || bytes >= sizeof(path)) return STATUS_NAME_TOO_LONG;
            if (!RtlCreateUnicodeString(&application_image.FullDllName, path)) return STATUS_NO_MEMORY;
            application_image.DllBase = GetModuleHandleW(NULL);
        }
        *result = &application_image;
        return STATUS_SUCCESS;
    }
    return STATUS_NO_MORE_ENTRIES;
}

NTSTATUS wani_image_snapshot(const void* address, MEMORY_IMAGE_INFORMATION* info, UNICODE_STRING* path)
{
    RtlEnterCriticalSection(&loader_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* guard = &loader_lock;
    for (GuestImage* image = images; image; image = image->next) {
        const LDR_DATA_TABLE_ENTRY* entry = &image->entry;
        if ((uintptr_t)address - (uintptr_t)entry->DllBase >= entry->SizeOfImage) continue;
        info->ImageBase = entry->DllBase;
        info->SizeOfImage = entry->SizeOfImage;
        if (path && !RtlCreateUnicodeString(path, entry->FullDllName.Buffer)) return STATUS_NO_MEMORY;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_FOUND;
}

uint32_t wani_pe_register_image(uint64_t base, uint64_t bytes, const uint16_t* path)
{
    if (!base || base > UINTPTR_MAX || !bytes || bytes > UINT32_MAX || bytes > UINTPTR_MAX - base || !path)
        return ERROR_INVALID_PARAMETER;
    RtlEnterCriticalSection(&loader_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &loader_lock;
    for (GuestImage* existing = images; existing; existing = existing->next)
        if ((uintptr_t)existing->entry.DllBase == base) return ERROR_ALREADY_EXISTS;
    GuestImage* image = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*image));
    if (!image) return ERROR_NOT_ENOUGH_MEMORY;
    if (!RtlCreateUnicodeString(&image->entry.FullDllName, path)) {
        RtlFreeHeap(GetProcessHeap(), 0, image);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    image->entry.DllBase = (void*)(uintptr_t)base;
    image->entry.SizeOfImage = bytes;
    const WCHAR* name = path;
    for (const WCHAR* p = path; *p; ++p) if (*p == '/' || *p == '\\') name = p + 1;
    RtlInitUnicodeString(&image->entry.BaseDllName, image->entry.FullDllName.Buffer + (name - path));
    if (!loader.Initialized) {
        loader.Length = sizeof(loader);
        loader.Initialized = TRUE;
        InitializeListHead(&loader.InLoadOrderModuleList);
        InitializeListHead(&loader.InMemoryOrderModuleList);
        InitializeListHead(&loader.InInitializationOrderModuleList);
        NtCurrentTeb()->Peb->LdrData = &loader;
        NtCurrentTeb()->Peb->LoaderLock = &loader_lock;
    }
    image->entry.LoadCount = 0xffff;
    InsertTailList(&loader.InLoadOrderModuleList, &image->entry.InLoadOrderLinks);
    InsertTailList(&loader.InMemoryOrderModuleList, &image->entry.InMemoryOrderLinks);
    InsertTailList(&loader.InInitializationOrderModuleList, &image->entry.InInitializationOrderLinks);
    image->next = images;
    images = image;
    return ERROR_SUCCESS;
}

uint32_t wani_pe_unregister_image(uint64_t base)
{
    RtlEnterCriticalSection(&loader_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &loader_lock;
    GuestImage** link = &images;
    while (*link && (uintptr_t)(*link)->entry.DllBase != base) link = &(*link)->next;
    if (!*link) return ERROR_INVALID_HANDLE;
    GuestImage* image = *link;
    mui_forget(image->entry.DllBase);
    *link = image->next;
    RemoveEntryList(&image->entry.InLoadOrderLinks);
    RemoveEntryList(&image->entry.InMemoryOrderLinks);
    RemoveEntryList(&image->entry.InInitializationOrderLinks);
    if (image->entry.ActivationContext) RtlReleaseActivationContext(image->entry.ActivationContext);
    RtlFreeUnicodeString(&image->entry.FullDllName);
    RtlFreeHeap(GetProcessHeap(), 0, image);
    return ERROR_SUCCESS;
}

IMAGE_NT_HEADERS* WINAPI RtlImageNtHeader(HMODULE module)
{
    const uintptr_t base = (uintptr_t)module & ~(uintptr_t)3;
    if (!base || wani_vm_readable((void*)base, sizeof(IMAGE_DOS_HEADER))) return NULL;
    const IMAGE_DOS_HEADER* dos = (void*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < sizeof(*dos) ||
        (ULONG)dos->e_lfanew > WANI_MAX_MEMORY_BYTES - sizeof(IMAGE_NT_HEADERS64)) return NULL;
    IMAGE_NT_HEADERS* nt = (void*)(base + dos->e_lfanew);
    if (wani_vm_readable(nt, sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER)) || nt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;
    const unsigned bytes = sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
    if (wani_vm_readable(nt, bytes)) return NULL;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return nt->FileHeader.SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER32) ? nt : NULL;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return nt->FileHeader.SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER64) ? nt : NULL;
    return NULL;
}

static void* image_rva(HMODULE module, ULONG rva, ULONG bytes)
{
    const uintptr_t base = (uintptr_t)module & ~(uintptr_t)3;
    const IMAGE_NT_HEADERS* nt = RtlImageNtHeader(module);
    if (!nt || rva > nt->OptionalHeader.SizeOfImage || bytes > nt->OptionalHeader.SizeOfImage - rva)
        return NULL;
    ULONG offset = rva;
    if (((uintptr_t)module & 1) && rva >= nt->OptionalHeader.SizeOfHeaders) {
        const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);
        if (wani_vm_readable(sections, nt->FileHeader.NumberOfSections * sizeof(*sections))) return NULL;
        BOOL found = FALSE;
        for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const IMAGE_SECTION_HEADER* section = &sections[i];
            if (rva < section->VirtualAddress || rva - section->VirtualAddress >= section->SizeOfRawData) continue;
            const ULONG delta = rva - section->VirtualAddress;
            if (bytes > section->SizeOfRawData - delta || section->PointerToRawData > UINT32_MAX - delta) return NULL;
            offset = section->PointerToRawData + delta;
            found = TRUE;
            break;
        }
        if (!found) return NULL;
    }
    if (offset > UINTPTR_MAX - base || bytes > UINTPTR_MAX - base - offset) return NULL;
    void* result = (void*)(base + offset);
    return wani_vm_readable(result, bytes) ? NULL : result;
}

void* WINAPI RtlImageDirectoryEntryToData(HMODULE module, BOOL mapped, WORD directory, ULONG* bytes)
{
    const IMAGE_NT_HEADERS* nt = RtlImageNtHeader(module);
    if (!nt) return NULL;
    const IMAGE_DATA_DIRECTORY* entry;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const IMAGE_OPTIONAL_HEADER64* header = (const void*)&nt->OptionalHeader;
        if (directory >= min(header->NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES)) return NULL;
        entry = &header->DataDirectory[directory];
    } else {
        const IMAGE_OPTIONAL_HEADER32* header = (const void*)&nt->OptionalHeader;
        if (directory >= min(header->NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES)) return NULL;
        entry = &header->DataDirectory[directory];
    }
    if (!entry->VirtualAddress || !entry->Size) return NULL;
    if (!mapped) module = (HMODULE)((uintptr_t)module | 1);
    void* result = image_rva(module, entry->VirtualAddress, entry->Size);
    if (result && bytes) *bytes = entry->Size;
    return result;
}

typedef struct ResourceTree { const unsigned char* base; ULONG bytes; } ResourceTree;
static const void* resource_at(const ResourceTree* tree, ULONG offset, SIZE_T bytes)
{
    return offset <= tree->bytes && bytes <= tree->bytes - offset ? tree->base + offset : NULL;
}

static const IMAGE_RESOURCE_DIRECTORY_ENTRY* resource_find(const ResourceTree* tree,
    const IMAGE_RESOURCE_DIRECTORY* directory, ULONG_PTR name, BOOL language)
{
    const ULONG offset = (const unsigned char*)(directory + 1) - tree->base;
    const unsigned count = directory->NumberOfNamedEntries + directory->NumberOfIdEntries;
    const IMAGE_RESOURCE_DIRECTORY_ENTRY* entries = resource_at(tree, offset, count * sizeof(*entries));
    if (!entries) return NULL;
    for (unsigned i = 0; i < count; ++i) {
        const IMAGE_RESOURCE_DIRECTORY_ENTRY* entry = &entries[i];
        if (entry->Name & IMAGE_RESOURCE_NAME_IS_STRING) {
            if (name <= UINT16_MAX) continue;
            const ULONG position = entry->Name & ~IMAGE_RESOURCE_NAME_IS_STRING;
            const WORD* length = resource_at(tree, position, sizeof(WORD));
            if (!length) return NULL;
            const WCHAR* text = resource_at(tree, position + sizeof(WORD), *length * sizeof(WCHAR));
            if (!text) return NULL;
            if (!RtlCompareUnicodeStrings(text, *length, (const WCHAR*)name, wcslen((const WCHAR*)name), TRUE)) return entry;
        } else if (name <= UINT16_MAX && entry->Id == name) return entry;
    }
    if (!language || !directory->NumberOfIdEntries) return NULL;
    if (name && PRIMARYLANGID(name)) {
        for (unsigned i = directory->NumberOfNamedEntries; i < count; ++i)
            if (entries[i].Id == MAKELANGID(PRIMARYLANGID(name), SUBLANG_NEUTRAL)) return &entries[i];
    }
    if (!name || name == MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT)) {
        const LANGID choices[] = {0, GetUserDefaultLangID(), GetSystemDefaultLangID(), 0x409};
        for (unsigned c = 0; c < ARRAYSIZE(choices); ++c)
            for (unsigned i = directory->NumberOfNamedEntries; i < count; ++i)
                if (entries[i].Id == choices[c]) return &entries[i];
        return &entries[directory->NumberOfNamedEntries];
    }
    return NULL;
}

static NTSTATUS resource_lookup(HMODULE module, const LDR_RESOURCE_INFO* info, ULONG levels,
    BOOL want_directory, const void** output)
{
    if (levels > 3 || !output || (levels && !info)) return STATUS_INVALID_PARAMETER;
    ResourceTree tree;
    tree.base = RtlImageDirectoryEntryToData(module, TRUE, IMAGE_DIRECTORY_ENTRY_RESOURCE, &tree.bytes);
    if (!tree.base) return STATUS_RESOURCE_DATA_NOT_FOUND;
    const void* node = resource_at(&tree, 0, sizeof(IMAGE_RESOURCE_DIRECTORY));
    const ULONG_PTR names[] = {info ? info->Type : 0, info ? info->Name : 0, info ? info->Language : 0};
    for (ULONG level = 0; level < levels; ++level) {
        if (!node) return STATUS_INVALID_IMAGE_FORMAT;
        const IMAGE_RESOURCE_DIRECTORY_ENTRY* entry = resource_find(&tree, node, names[level], level == 2);
        if (!entry) return level == 0 ? STATUS_RESOURCE_TYPE_NOT_FOUND : level == 1 ?
            STATUS_RESOURCE_NAME_NOT_FOUND : STATUS_RESOURCE_LANG_NOT_FOUND;
        const BOOL directory = !!(entry->OffsetToData & IMAGE_RESOURCE_DATA_IS_DIRECTORY);
        if (directory != (level + 1 < levels || want_directory)) return STATUS_RESOURCE_DATA_NOT_FOUND;
        node = resource_at(&tree, entry->OffsetToData & ~IMAGE_RESOURCE_DATA_IS_DIRECTORY,
            directory ? sizeof(IMAGE_RESOURCE_DIRECTORY) : sizeof(IMAGE_RESOURCE_DATA_ENTRY));
    }
    if (!node) return STATUS_INVALID_IMAGE_FORMAT;
    *output = node;
    return STATUS_SUCCESS;
}

#include "image-mui.inc"

NTSTATUS WINAPI LdrFindResource_U(HMODULE module, const LDR_RESOURCE_INFO* info, ULONG levels,
    const IMAGE_RESOURCE_DATA_ENTRY** output)
{
    return mui_lookup(module, info, levels, FALSE, (const void**)output);
}
NTSTATUS WINAPI LdrFindResourceDirectory_U(HMODULE module, const LDR_RESOURCE_INFO* info, ULONG levels,
    const IMAGE_RESOURCE_DIRECTORY** output)
{
    return mui_lookup(module, info, levels, TRUE, (const void**)output);
}
NTSTATUS WINAPI LdrAccessResource(HMODULE module, const IMAGE_RESOURCE_DATA_ENTRY* entry, void** output, ULONG* bytes)
{
    if (!entry || wani_vm_readable(entry, sizeof(*entry))) return STATUS_INVALID_PARAMETER;
    RtlEnterCriticalSection(&loader_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &loader_lock;
    module = mui_resource_owner(module, entry);
    void* data = image_rva(module, entry->OffsetToData, entry->Size);
    if (!data) return STATUS_INVALID_IMAGE_FORMAT;
    if (output) *output = data;
    if (bytes) *bytes = entry->Size;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlFindMessage(HMODULE module, ULONG type, ULONG language, ULONG id,
    const MESSAGE_RESOURCE_ENTRY** output)
{
    if (!output) return STATUS_INVALID_PARAMETER;
    const LDR_RESOURCE_INFO resource = {type, 1, language};
    const IMAGE_RESOURCE_DATA_ENTRY* entry;
    NTSTATUS status = LdrFindResource_U(module, &resource, 3, &entry);
    if (status) return status;
    void* content;
    ULONG bytes;
    status = LdrAccessResource(module, entry, &content, &bytes);
    if (status) return status;
    if (bytes < sizeof(DWORD)) return STATUS_INVALID_IMAGE_FORMAT;
    const MESSAGE_RESOURCE_DATA* table = content;
    if (table->NumberOfBlocks > (bytes - sizeof(DWORD)) / sizeof(MESSAGE_RESOURCE_BLOCK))
        return STATUS_INVALID_IMAGE_FORMAT;
    for (DWORD b = 0; b < table->NumberOfBlocks; ++b) {
        const MESSAGE_RESOURCE_BLOCK* block = &table->Blocks[b];
        if (id < block->LowId || id > block->HighId) continue;
        DWORD offset = block->OffsetToEntries;
        const DWORD count = id - block->LowId;
        if (count > bytes / sizeof(WORD)) return STATUS_INVALID_IMAGE_FORMAT;
        for (DWORD index = 0; index <= count; ++index) {
            if (offset > bytes || bytes - offset < offsetof(MESSAGE_RESOURCE_ENTRY, Text)) break;
            const MESSAGE_RESOURCE_ENTRY* message = (const void*)((const unsigned char*)content + offset);
            if (message->Length <= offsetof(MESSAGE_RESOURCE_ENTRY, Text) || message->Length > bytes - offset) break;
            if (index == count) {
                const DWORD text_bytes = message->Length - offsetof(MESSAGE_RESOURCE_ENTRY, Text);
                if (message->Flags & MESSAGE_RESOURCE_UNICODE) {
                    if (text_bytes & 1) return STATUS_INVALID_IMAGE_FORMAT;
                    const WCHAR* text = (const void*)message->Text;
                    DWORD units = 0;
                    while (units < text_bytes / sizeof(WCHAR) && text[units]) ++units;
                    if (units == text_bytes / sizeof(WCHAR)) return STATUS_INVALID_IMAGE_FORMAT;
                } else if (!memchr(message->Text, 0, text_bytes)) return STATUS_INVALID_IMAGE_FORMAT;
                *output = message;
                return STATUS_SUCCESS;
            }
            offset += message->Length;
        }
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    return STATUS_MESSAGE_NOT_FOUND;
}

DWORD wani_image_message(HMODULE module, DWORD id, DWORD language, WCHAR* output, DWORD capacity)
{
    const MESSAGE_RESOURCE_ENTRY* message;
    const NTSTATUS status = RtlFindMessage(module, 11, language, id, &message);
    if (status) { SetLastError(RtlNtStatusToDosError(status)); return 0; }
    if (message->Flags & MESSAGE_RESOURCE_UNICODE) {
        const WCHAR* text = (const void*)message->Text;
        const SIZE_T units = wcslen(text);
        if (units >= capacity) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        memcpy(output, text, (units + 1) * sizeof(WCHAR));
        return units;
    }
    const int units = MultiByteToWideChar(CP_ACP, 0, (const char*)message->Text, -1, output, capacity);
    return units ? units - 1 : 0;
}
