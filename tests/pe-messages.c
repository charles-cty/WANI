/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <wani-pe.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

enum {
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) pe_id_##name,
#include "../sdk/pe/exports.inc"
#undef WANI_PE_EXPORT
};

static void put_pointer(void* destination, unsigned bits, uint64_t value)
{
    memcpy(destination, &value, bits / 8);
}

static int check_width(unsigned bits)
{
    wani_pe_context context = {.version = 1, .address_bits = bits};
    const uint64_t allocation[] = {0, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE};
    uint64_t base;
    CHECK(!wani_pe_invoke(&context, pe_id_VirtualAlloc, allocation, 4, &base) && base);
    CHECK(bits != 32 || base <= UINT32_MAX);
    char* memory = (char*)(uintptr_t)base;
    const unsigned width = bits / 8;
    strcpy(memory, "%2!u!:%1:%3!I64x!");
    strcpy(memory + 128, "abc");
    unsigned char* values = (unsigned char*)memory + 256;
    put_pointer(values, bits, base + 128);
    put_pointer(values + width, bits, 37);
    const uint64_t integer = UINT64_C(0x123456789abcdef0);
    memcpy(values + width * 2, &integer, sizeof(integer));
    put_pointer(memory + 384, bits, base + 256);
    uint64_t args[] = {FORMAT_MESSAGE_FROM_STRING, base, 0, 0, base + 512, 256, base + 384};
    uint64_t result;
    CHECK(!wani_pe_invoke(&context, pe_id_FormatMessageA, args, 7, &result) && result == 23);
    CHECK(!strcmp(memory + 512, "37:abc:123456789abcdef0"));
    args[0] |= FORMAT_MESSAGE_ARGUMENT_ARRAY;
    args[6] = base + 256;
    CHECK(!wani_pe_invoke(&context, pe_id_FormatMessageA, args, 7, &result) && result == 23);
    CHECK(!strcmp(memory + 512, "37:abc:123456789abcdef0"));
    memcpy(memory + 1024, L"%2!u!:%1:%3!I64x!", sizeof(L"%2!u!:%1:%3!I64x!"));
    memcpy(memory + 1152, L"abc", sizeof(L"abc"));
    put_pointer(values, bits, base + 1152);
    args[0] = FORMAT_MESSAGE_FROM_STRING;
    args[1] = base + 1024;
    args[6] = base + 384;
    CHECK(!wani_pe_invoke(&context, pe_id_FormatMessageW, args, 7, &result) && result == 23);
    CHECK(!wcscmp((WCHAR*)(memory + 512), L"37:abc:123456789abcdef0"));
    args[0] = FORMAT_MESSAGE_FROM_SYSTEM;
    args[1] = 0;
    args[2] = ERROR_BAD_EXE_FORMAT;
    args[3] = 0x409;
    CHECK(!wani_pe_invoke(&context, pe_id_FormatMessageW, args, 7, &result) && result);
    CHECK(wcsstr((WCHAR*)(memory + 512), L"abc"));
    IMAGE_DOS_HEADER* dos = (void*)memory;
    memset(memory, 0, 512);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 128;
    IMAGE_NT_HEADERS64* nt64 = (void*)(memory + 128);
    IMAGE_NT_HEADERS32* nt32 = (void*)(memory + 128);
    nt64->Signature = IMAGE_NT_SIGNATURE;
    IMAGE_DATA_DIRECTORY* directory;
    if (bits == 64) {
        nt64->FileHeader.SizeOfOptionalHeader = sizeof(nt64->OptionalHeader);
        nt64->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt64->OptionalHeader.SizeOfImage = 65536;
        nt64->OptionalHeader.SizeOfHeaders = 512;
        nt64->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        directory = &nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    } else {
        nt32->FileHeader.SizeOfOptionalHeader = sizeof(nt32->OptionalHeader);
        nt32->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
        nt32->OptionalHeader.SizeOfImage = 65536;
        nt32->OptionalHeader.SizeOfHeaders = 512;
        nt32->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        directory = &nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    }
    *directory = (IMAGE_DATA_DIRECTORY){4096, 4096};
    for (unsigned level = 0; level < 3; ++level) {
        IMAGE_RESOURCE_DIRECTORY* tree = (void*)(memory + 4096 + 24 * level);
        tree->NumberOfIdEntries = 1;
        IMAGE_RESOURCE_DIRECTORY_ENTRY* child = (void*)(tree + 1);
        child->Id = level == 0 ? 11 : level == 1 ? 1 : 0x409;
        child->OffsetToData = level == 2 ? 72 : IMAGE_RESOURCE_DATA_IS_DIRECTORY | (24 * (level + 1));
    }
    IMAGE_RESOURCE_DATA_ENTRY* data = (void*)(memory + 4096 + 72);
    MESSAGE_RESOURCE_DATA* messages = (void*)(memory + 8192);
    messages->NumberOfBlocks = 1;
    messages->Blocks[0] = (MESSAGE_RESOURCE_BLOCK){0x7001, 0x7001, 16};
    MESSAGE_RESOURCE_ENTRY* message = (void*)(memory + 8192 + 16);
    message->Flags = MESSAGE_RESOURCE_UNICODE;
    message->Length = offsetof(MESSAGE_RESOURCE_ENTRY, Text) + sizeof(L"resource %1");
    memcpy(message->Text, L"resource %1", sizeof(L"resource %1"));
    *data = (IMAGE_RESOURCE_DATA_ENTRY){8192, 16 + message->Length, 1200, 0};
    args[0] = FORMAT_MESSAGE_FROM_HMODULE;
    args[1] = base;
    args[2] = 0x7001;
    put_pointer(memory + 2048, bits, base + 1152);
    put_pointer(memory + 2176, bits, base + 2048);
    args[6] = base + 2176;
    CHECK(!wani_pe_invoke(&context, pe_id_FormatMessageW, args, 7, &result) && result == 12);
    CHECK(!wcscmp((WCHAR*)(memory + 512), L"resource abc"));
    /* Reuse the resource tree to load a manifest from each machine image ABI. */
    const char manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Wani.ResourceTest\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
        "<file name=\"wani-resource.dll\"/></assembly>";
    IMAGE_RESOURCE_DIRECTORY_ENTRY* type = (void*)(memory + 4096 + sizeof(IMAGE_RESOURCE_DIRECTORY));
    type->Id = 24;
    memcpy(memory + 8192, manifest, sizeof(manifest));
    data->Size = sizeof(manifest) - 1;
    CHECK(!wani_pe_register_image(base, 65536, (const uint16_t*)L"C:\\resource-test.exe"));
    ACTCTXW description = {.cbSize = sizeof(description),
        .dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID,
        .lpResourceName = MAKEINTRESOURCEW(1), .hModule = (HMODULE)(uintptr_t)base};
    HANDLE activation = CreateActCtxW(&description);
    CHECK(activation != INVALID_HANDLE_VALUE);
    ULONG_PTR cookie;
    CHECK(ActivateActCtx(activation, &cookie));
    ACTCTX_SECTION_KEYED_DATA keyed = {.cbSize = sizeof(keyed)};
    CHECK(FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL,
        ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"wani-resource.dll", &keyed));
    CHECK(keyed.hActCtx == activation && keyed.lpData && keyed.ulAssemblyRosterIndex == 1);
    ReleaseActCtx(keyed.hActCtx);
    CHECK(DeactivateActCtx(0, cookie));
    ReleaseActCtx(activation);
    CHECK(!wani_pe_unregister_image(base));
    const uint64_t release[] = {base, 0, MEM_RELEASE};
    CHECK(!wani_pe_invoke(&context, pe_id_VirtualFree, release, 3, &result) && result);
    return 0;
}

int main(void)
{
    CHECK(!check_width(32));
    CHECK(!check_width(64));
    return 0;
}
