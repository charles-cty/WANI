// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include <windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include "native_pe.hpp"
#include <condition_variable>
#include "native_context.hpp"
#include "vm.hpp"
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <intrin.h>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

extern "C" {
struct NativeExport { const char* module; const char* name; unsigned ordinal; std::uintptr_t address; };
struct NativeApiSet { const char* contract; const char* module; };
extern const NativeExport wani_native_exports[];
extern const NativeApiSet wani_native_api_sets[];
extern const char* const wani_native_modules[];
extern unsigned long _tls_index;
void* wani_native_guest_teb();
void guest_wani_finish_guest();
BOOL wani_native_image_base(void*, const wchar_t*);
ULONG wani_native_register_module(void*, ULONG, const wchar_t*);
__declspec(noreturn) void wani_control_failure(const unsigned char*, std::size_t);
HANDLE guest_CreateFileW(const wchar_t*, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
BOOL guest_ReadFile(HANDLE, void*, DWORD, DWORD*, OVERLAPPED*);
BOOL guest_CloseHandle(HANDLE);
BOOL guest_GetFileSizeEx(HANDLE, LARGE_INTEGER*);
DWORD guest_GetLastError();
}

namespace wani::host::native {
namespace {
bool enabled = false;
GuestVm* memory;
const unsigned char* input;
std::size_t input_bytes;
std::recursive_mutex loader_lock;

[[noreturn]] void fail(const std::string& message) { throw std::runtime_error("Native PE: " + message); }
void check(bool condition, const char* message) { if (!condition) fail(message); }
bool range(std::size_t offset, std::size_t bytes, std::size_t length)
{
    return offset <= length && bytes <= length - offset;
}
std::string lower(std::string value)
{
    for (auto& c : value) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return value;
}
std::string narrow(const std::wstring& value)
{
    if (value.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    check(count != 0, "Invalid UTF-16 module name");
    std::string result(count, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), count, nullptr, nullptr);
    return result;
}
std::wstring wide(const std::string& value)
{
    if (value.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    check(count != 0, "Invalid UTF-8 module name");
    std::wstring result(count, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), count);
    return result;
}
std::string module_name(const std::wstring& path)
{
    const auto separator = path.find_last_of(L"/\\");
    auto result = lower(narrow(path.substr(separator == path.npos ? 0 : separator + 1)));
    if (result.find('.') == result.npos) result += ".dll";
    return result;
}
std::string canonical(std::string name)
{
    name = lower(std::move(name));
    if (name.find('.') == name.npos) name += ".dll";
    if (name.compare(0, 4, "api-") && name.compare(0, 4, "ext-")) return name;
    const auto suffix = name.rfind('-');
    const auto contract = name.substr(0, suffix);
    for (const auto* item = wani_native_api_sets; item->contract; ++item)
        if (contract == item->contract) return item->module;
    fail("Unknown API-set " + name);
}

struct Module {
    std::wstring path;
    std::string name;
    unsigned char* base = nullptr;
    DWORD size = 0, entry = 0;
    IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};
    bool builtin = false, dll = false, ready = false, initializing = false, initialized = false, failed = false;
    DWORD tls_index = MAXDWORD;
    std::vector<unsigned char> tls_data;
    std::size_t tls_zero = 0;
    std::vector<PIMAGE_TLS_CALLBACK> callbacks;
    std::vector<Module*> dependencies;

    template<class T> T* at(std::size_t rva, std::size_t count = 1) const
    {
        check(count <= SIZE_MAX / sizeof(T) && range(rva, count * sizeof(T), size), "Image RVA is outside the image");
        return reinterpret_cast<T*>(base + rva);
    }
    std::string text(DWORD rva) const
    {
        const char* value = at<char>(rva);
        const auto end = static_cast<const char*>(memchr(value, 0, size - rva));
        check(end && end - value <= 32768, "Invalid image string");
        return {value, end};
    }
};
std::vector<std::unique_ptr<Module>> modules;
std::vector<Module*> initialized_modules;
Module* application;
std::wstring application_directory;
DWORD next_tls;
unsigned active_threads = 1;
bool exiting = false, pe_ready = false;
std::condition_variable_any ready_condition;
thread_local void** thread_tls;
thread_local std::vector<std::uintptr_t> tls_storage;

void protect(Module& module, std::size_t rva, std::size_t bytes, ULONG protection)
{
    if (!bytes) return;
    const auto begin = rva & ~std::size_t{4095};
    bytes = ((rva + bytes + 4095) & ~std::size_t{4095}) - begin;
    ULONG previous;
    check(memory->protect(reinterpret_cast<std::uintptr_t>(module.base) + begin, bytes, protection, previous) >= 0,
        "Cannot apply image page protection");
}
Module* find(const std::string& name)
{
    for (auto& module : modules) if (module->name == name) return module.get();
    return nullptr;
}
Module* handle(std::uintptr_t value)
{
    for (auto& module : modules) if (reinterpret_cast<std::uintptr_t>(module->base) == value) return module.get();
    return nullptr;
}
Module* builtin(const std::string& name)
{
    std::vector<const NativeExport*> exports;
    for (auto* item = wani_native_exports; item->module; ++item)
        if (name == item->module) exports.push_back(item);
    bool known = !exports.empty();
    for (const auto* item = wani_native_modules; *item; ++item) known = known || name == *item;
    if (!known) return nullptr;
    std::sort(exports.begin(), exports.end(), [](auto* a, auto* b) { return strcmp(a->name, b->name) < 0; });
    auto storage = std::make_unique<Module>();
    auto& module = *storage;
    module.name = name;
    module.path = L"C:\\Windows\\System32\\" + wide(name);
    check(exports.size() <= UINT16_MAX, "Too many Wine exports");
    DWORD maximum = static_cast<DWORD>(exports.size());
    std::size_t strings = name.size() + 1;
    for (auto* item : exports) {
        maximum = (std::max)(maximum, static_cast<DWORD>(item->ordinal));
        strings += strlen(item->name) + 1;
    }
    check(maximum <= UINT16_MAX, "Wine export ordinal exceeds the PE limit");
    const auto table_bytes = 4096 + sizeof(IMAGE_EXPORT_DIRECTORY) + maximum * sizeof(DWORD) +
        exports.size() * (sizeof(DWORD) + sizeof(WORD)) + strings;
    const DWORD code_base = static_cast<DWORD>((table_bytes + 4095) & ~std::size_t{4095});
    const DWORD code_bytes = static_cast<DWORD>((exports.size() * 16 + 4095) & ~std::size_t{4095});
    module.size = code_base + code_bytes;
    std::uintptr_t address = 0;
    check(memory->reserve(address, module.size, PAGE_READWRITE, true) >= 0, "Cannot allocate a Wine module image");
    module.base = reinterpret_cast<unsigned char*>(address);
    module.builtin = module.dll = module.ready = true;
    auto* dos = module.at<IMAGE_DOS_HEADER>(0);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = module.at<IMAGE_NT_HEADERS64>(0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = address;
    nt->OptionalHeader.SizeOfImage = module.size;
    nt->OptionalHeader.SizeOfHeaders = 4096;
    nt->OptionalHeader.SectionAlignment = 4096;
    nt->OptionalHeader.FileAlignment = 512;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto* directory = module.at<IMAGE_EXPORT_DIRECTORY>(4096);
    DWORD cursor = 4096 + sizeof(*directory);
    directory->Base = 1;
    std::vector<bool> reserved_ordinals(maximum);
    for (auto* item : exports) if (item->ordinal) {
        check(!reserved_ordinals[item->ordinal - 1], "Conflicting Wine export ordinal");
        reserved_ordinals[item->ordinal - 1] = true;
    }
    directory->NumberOfFunctions = maximum;
    directory->NumberOfNames = static_cast<DWORD>(exports.size());
    directory->AddressOfFunctions = cursor;
    auto* functions = module.at<DWORD>(cursor, maximum);
    cursor += maximum * sizeof(DWORD);
    directory->AddressOfNames = cursor;
    auto* names = module.at<DWORD>(cursor, exports.size());
    cursor += static_cast<DWORD>(exports.size() * sizeof(DWORD));
    directory->AddressOfNameOrdinals = cursor;
    auto* ordinals = module.at<WORD>(cursor, exports.size());
    cursor += static_cast<DWORD>(exports.size() * sizeof(WORD));
    directory->Name = cursor;
    memcpy(module.at<char>(cursor, name.size() + 1), name.c_str(), name.size() + 1);
    cursor += static_cast<DWORD>(name.size() + 1);
    // Generated entry thunks retain the application's instruction bytes.
    DWORD slot = 0;
    for (unsigned i = 0; i < exports.size(); ++i) {
        const auto* item = exports[i];
        if (item->ordinal) slot = item->ordinal - 1;
        else {
            slot = 0;
            while (slot < maximum && (functions[slot] || reserved_ordinals[slot])) ++slot;
        }
        check(slot < maximum && !functions[slot], "Conflicting Wine export ordinal");
        const DWORD thunk = code_base + i * 16;
        auto* code = module.at<unsigned char>(thunk, 16);
        code[0] = 0xff; code[1] = 0x25; // jmp qword ptr [rip]
        const auto target = item->address;
        memcpy(code + 6, &target, sizeof(target));
        functions[slot] = thunk;
        names[i] = cursor;
        ordinals[i] = static_cast<WORD>(slot);
        const auto length = strlen(item->name) + 1;
        check(cursor + length <= code_base, "Wine export table is too large");
        memcpy(module.at<char>(cursor, length), item->name, length);
        cursor += static_cast<DWORD>(length);
    }
    module.directories[IMAGE_DIRECTORY_ENTRY_EXPORT] = {4096, cursor - 4096};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = module.directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    protect(module, 0, code_base, PAGE_READONLY);
    protect(module, code_base, code_bytes, PAGE_EXECUTE_READ);
    FlushInstructionCache(GetCurrentProcess(), module.base, module.size);
    auto* result = &module;
    modules.push_back(std::move(storage));
    ULONG registered;
    { const GuestScope guest; registered = wani_native_register_module(module.base, module.size, module.path.c_str()); }
    check(registered == 0, "Cannot register a Wine module");
    return result;
}

std::vector<unsigned char> read_file(const std::wstring& path)
{
    HANDLE file;
    DWORD error;
    {
        const GuestScope guest;
        file = guest_CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        error = guest_GetLastError();
    }
    if (file == INVALID_HANDLE_VALUE)
        fail("Cannot open guest DLL " + narrow(path) + " (error " + std::to_string(error) + ")");
    LARGE_INTEGER length{};
    BOOL queried;
    {
        const GuestScope guest;
        queried = guest_GetFileSizeEx(file, &length);
    }
    if (!queried || length.QuadPart <= 0 || length.QuadPart > WANI_MAX_MEMORY_BYTES) {
        { const GuestScope guest; guest_CloseHandle(file); }
        fail("Invalid guest DLL size");
    }
    std::vector<unsigned char> bytes(static_cast<std::size_t>(length.QuadPart));
    std::size_t done = 0;
    while (done < bytes.size()) {
        DWORD actual = 0;
        const DWORD count = static_cast<DWORD>((std::min)(bytes.size() - done, std::size_t{WANI_MAX_TRANSFER_BYTES}));
        BOOL read;
        {
            const GuestScope guest;
            read = guest_ReadFile(file, bytes.data() + done, count, &actual, nullptr);
        }
        if (!read || !actual) {
            { const GuestScope guest; guest_CloseHandle(file); }
            fail("Cannot read guest DLL");
        }
        done += actual;
    }
    { const GuestScope guest; guest_CloseHandle(file); }
    return bytes;
}

Module* load(const std::wstring&, bool = false);
std::uintptr_t resolve(Module& module, const char* name, unsigned depth = 0)
{
    check(depth < 32, "Export forwarding cycle");
    const auto directory = module.directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!directory.Size) return 0;
    const auto* exports = module.at<IMAGE_EXPORT_DIRECTORY>(directory.VirtualAddress);
    const auto* functions = module.at<DWORD>(exports->AddressOfFunctions, exports->NumberOfFunctions);
    DWORD index = MAXDWORD;
    const auto ordinal = reinterpret_cast<std::uintptr_t>(name);
    if (ordinal <= UINT16_MAX) {
        if (ordinal < exports->Base) return 0;
        index = static_cast<DWORD>(ordinal - exports->Base);
    } else {
        const auto* names = module.at<DWORD>(exports->AddressOfNames, exports->NumberOfNames);
        const auto* ordinals = module.at<WORD>(exports->AddressOfNameOrdinals, exports->NumberOfNames);
        for (DWORD i = 0; i < exports->NumberOfNames; ++i)
            if (module.text(names[i]) == name) { index = ordinals[i]; break; }
    }
    if (index >= exports->NumberOfFunctions || !functions[index]) return 0;
    const DWORD rva = functions[index];
    if (rva >= directory.VirtualAddress && rva - directory.VirtualAddress < directory.Size) {
        const auto forward = module.text(rva);
        const auto separator = forward.find_last_of('.');
        check(separator != forward.npos, "Invalid forwarded export");
        auto* dependency = load(wide(forward.substr(0, separator)));
        const auto symbol = forward.substr(separator + 1);
        if (!symbol.empty() && symbol[0] == '#') {
            char* end;
            const auto number = strtoul(symbol.c_str() + 1, &end, 10);
            check(!*end && number > 0 && number <= UINT16_MAX, "Invalid forwarded ordinal");
            return resolve(*dependency, reinterpret_cast<const char*>(static_cast<std::uintptr_t>(number)), depth + 1);
        }
        return resolve(*dependency, symbol.c_str(), depth + 1);
    }
    return reinterpret_cast<std::uintptr_t>(module.at<unsigned char>(rva));
}

void imports(Module& module, DWORD lookup, DWORD destination, Module& dependency)
{
    check(lookup && destination, "Invalid import table");
    for (std::size_t i = 0; ; ++i) {
        const auto value = *module.at<ULONGLONG>(std::size_t{lookup} + i * 8);
        auto* output = module.at<ULONGLONG>(std::size_t{destination} + i * 8);
        if (!value) break;
        std::string text;
        const char* symbol;
        if (IMAGE_SNAP_BY_ORDINAL64(value)) symbol = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(IMAGE_ORDINAL64(value)));
        else {
            check(value <= UINT32_MAX - 2, "Invalid import name RVA");
            text = module.text(static_cast<DWORD>(value) + 2);
            symbol = text.c_str();
        }
        const auto address = resolve(dependency, symbol);
        if (!address) fail("Missing Wine/WANI export " + dependency.name + "!" +
            (text.empty() ? "#" + std::to_string(reinterpret_cast<std::uintptr_t>(symbol)) : text));
        *output = address;
    }
}

Module* map_image(const std::wstring& path, const unsigned char* data, std::size_t bytes, bool main)
{
    check(bytes >= sizeof(IMAGE_DOS_HEADER), "Truncated DOS header");
    IMAGE_DOS_HEADER dos;
    memcpy(&dos, data, sizeof(dos));
    check(dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= sizeof(dos) &&
        range(dos.e_lfanew, sizeof(IMAGE_NT_HEADERS64), bytes), "Invalid PE header");
    IMAGE_NT_HEADERS64 nt;
    memcpy(&nt, data + dos.e_lfanew, sizeof(nt));
    check(nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
        nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
        nt.FileHeader.SizeOfOptionalHeader == sizeof(IMAGE_OPTIONAL_HEADER64) &&
        nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_NUMBEROF_DIRECTORY_ENTRIES, "Expected an x64 PE image");
    const auto& optional = nt.OptionalHeader;
    check(optional.SizeOfImage && optional.SizeOfImage <= WANI_MAX_MEMORY_BYTES &&
        optional.SizeOfHeaders >= static_cast<std::size_t>(dos.e_lfanew) + sizeof(nt) &&
        optional.SizeOfHeaders <= optional.SizeOfImage && optional.SizeOfHeaders <= bytes &&
        optional.SectionAlignment >= 4096 && !(optional.SectionAlignment & (optional.SectionAlignment - 1)) &&
        optional.SizeOfImage % 4096 == 0 && nt.FileHeader.NumberOfSections <= 96,
        "Invalid image size or section alignment");
    check(optional.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI || optional.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI,
        "Unsupported PE subsystem");
    const auto section_offset = static_cast<std::size_t>(dos.e_lfanew) + sizeof(nt);
    const auto section_bytes = std::size_t{nt.FileHeader.NumberOfSections} * sizeof(IMAGE_SECTION_HEADER);
    check(range(section_offset, section_bytes, optional.SizeOfHeaders), "Truncated section table");
    std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);
    memcpy(sections.data(), data + section_offset, section_bytes);
    DWORD previous_end = (optional.SizeOfHeaders + 4095) & ~4095u;
    for (const auto& section : sections) {
        const DWORD size = (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
        check(section.VirtualAddress % optional.SectionAlignment == 0 && section.VirtualAddress >= previous_end &&
            range(section.VirtualAddress, size, optional.SizeOfImage) &&
            (!section.SizeOfRawData || range(section.PointerToRawData, section.SizeOfRawData, bytes)), "Invalid or overlapping PE section");
        previous_end = section.VirtualAddress + size;
    }
    auto storage = std::make_unique<Module>();
    auto& module = *storage;
    module.path = path;
    module.name = module_name(path);
    module.dll = (nt.FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    check(main != module.dll, "Expected an EXE for the main image and a DLL for a dependency");
    module.size = optional.SizeOfImage;
    module.entry = optional.AddressOfEntryPoint;
    check(!module.entry || module.entry < module.size, "Entry point is outside the image");
    for (unsigned i = 0; i < optional.NumberOfRvaAndSizes; ++i) {
        module.directories[i] = optional.DataDirectory[i];
        if (i != IMAGE_DIRECTORY_ENTRY_SECURITY)
            check(range(optional.DataDirectory[i].VirtualAddress, optional.DataDirectory[i].Size, module.size), "Invalid PE data directory");
    }
    check(!module.directories[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size, "Managed PE images require a CLR");
    std::uintptr_t address = static_cast<std::uintptr_t>(optional.ImageBase);
    if (memory->reserve(address, module.size, PAGE_READWRITE, true) < 0) {
        address = 0;
        check(memory->reserve(address, module.size, PAGE_READWRITE, true) >= 0, "Cannot allocate the PE image within its memory budget");
    }
    module.base = reinterpret_cast<unsigned char*>(address);
    // Keep module state until process exit. It also bounds cycles in imports.
    auto* result = &module;
    modules.push_back(std::move(storage));
    if (main) application = result;
    struct FailureGuard {
        Module& module;
        ~FailureGuard() { if (!module.ready) module.failed = true; }
    } failure{module};
    ULONG registered;
    { const GuestScope guest; registered = wani_native_register_module(module.base, module.size, module.path.c_str()); }
    check(registered == 0, "Cannot register a guest image");
    memcpy(module.base, data, optional.SizeOfHeaders);
    for (const auto& section : sections)
        if (section.SizeOfRawData) memcpy(module.at<unsigned char>(section.VirtualAddress, section.SizeOfRawData),
            data + section.PointerToRawData, section.SizeOfRawData);
    const ULONGLONG delta = address - optional.ImageBase;
    if (delta) {
        const auto directory = module.directories[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        check(!(nt.FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED) && (!directory.Size || directory.VirtualAddress),
            "Image cannot relocate from its preferred base");
        std::size_t offset = 0;
        while (offset < directory.Size) {
            check(range(offset, sizeof(IMAGE_BASE_RELOCATION), directory.Size), "Truncated relocation block");
            const auto* block = module.at<IMAGE_BASE_RELOCATION>(std::size_t{directory.VirtualAddress} + offset);
            check(block->SizeOfBlock >= sizeof(*block) && !(block->SizeOfBlock & 1) &&
                range(offset, block->SizeOfBlock, directory.Size), "Invalid relocation block");
            const auto count = (block->SizeOfBlock - sizeof(*block)) / sizeof(WORD);
            const auto* entries = reinterpret_cast<const WORD*>(block + 1);
            for (unsigned i = 0; i < count; ++i) {
                const auto type = entries[i] >> 12;
                if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
                check(type == IMAGE_REL_BASED_DIR64, "Unsupported x64 relocation");
                *module.at<ULONGLONG>(std::size_t{block->VirtualAddress} + (entries[i] & 0xfff)) += delta;
            }
            offset += block->SizeOfBlock;
        }
    }
    auto directory = module.directories[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory.Size) {
        bool terminated = false;
        for (std::size_t offset = 0; range(offset, sizeof(IMAGE_IMPORT_DESCRIPTOR), directory.Size); offset += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            const auto* item = module.at<IMAGE_IMPORT_DESCRIPTOR>(std::size_t{directory.VirtualAddress} + offset);
            if (!item->Name) { terminated = true; break; }
            auto* dependency = load(wide(module.text(item->Name)));
            module.dependencies.push_back(dependency);
            imports(module, item->OriginalFirstThunk ? item->OriginalFirstThunk : item->FirstThunk, item->FirstThunk, *dependency);
        }
        check(terminated, "Unterminated import directory");
    }
    directory = module.directories[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (directory.Size) {
        struct Delay { DWORD flags, name, handle, iat, names, bound, unload, stamp; };
        bool terminated = false;
        for (std::size_t offset = 0; range(offset, sizeof(Delay), directory.Size); offset += sizeof(Delay)) {
            const auto* item = module.at<Delay>(std::size_t{directory.VirtualAddress} + offset);
            if (!item->name) { terminated = true; break; }
            check(item->flags == 1, "Delay imports must use RVAs");
            auto* dependency = load(wide(module.text(item->name)));
            module.dependencies.push_back(dependency);
            imports(module, item->names, item->iat, *dependency);
            if (item->handle) *module.at<ULONGLONG>(item->handle) = reinterpret_cast<ULONGLONG>(dependency->base);
        }
        check(terminated, "Unterminated delay import directory");
    }
    directory = module.directories[IMAGE_DIRECTORY_ENTRY_TLS];
    if (directory.Size) {
        check(directory.Size >= sizeof(IMAGE_TLS_DIRECTORY64), "Truncated TLS directory");
        check(active_threads == 1, "Loading a new static TLS module while secondary threads run is unsupported");
        const auto* tls = module.at<IMAGE_TLS_DIRECTORY64>(directory.VirtualAddress);
        const auto base = reinterpret_cast<ULONGLONG>(module.base);
        const bool no_template = tls->StartAddressOfRawData == 0 && tls->EndAddressOfRawData == 0;
        check(next_tls < 256 && (no_template || (tls->EndAddressOfRawData >= tls->StartAddressOfRawData &&
            tls->StartAddressOfRawData >= base && range(tls->StartAddressOfRawData - base,
            tls->EndAddressOfRawData - tls->StartAddressOfRawData, module.size))), "Invalid static TLS range or module limit");
        const auto length = static_cast<std::size_t>(tls->EndAddressOfRawData - tls->StartAddressOfRawData);
        check(length + std::size_t{tls->SizeOfZeroFill} <= WANI_MAX_MEMORY_BYTES, "Static TLS exceeds the memory limit");
        module.tls_index = next_tls++;
        *module.at<DWORD>(static_cast<std::size_t>(tls->AddressOfIndex - base)) = module.tls_index;
        if (length) {
            const auto* start = module.at<unsigned char>(static_cast<std::size_t>(tls->StartAddressOfRawData - base), length);
            module.tls_data.assign(start, start + length);
        }
        module.tls_zero = tls->SizeOfZeroFill;
        if (tls->AddressOfCallBacks) {
            for (std::size_t i = 0; ; ++i) {
                const auto callback = *module.at<ULONGLONG>(static_cast<std::size_t>(tls->AddressOfCallBacks - base) + i * 8);
                if (!callback) break;
                check(callback >= base && callback - base < module.size, "TLS callback is outside the image");
                module.callbacks.push_back(reinterpret_cast<PIMAGE_TLS_CALLBACK>(callback));
            }
        }
    }
    directory = module.directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (directory.Size) {
        check(directory.Size % sizeof(RUNTIME_FUNCTION) == 0, "Invalid x64 unwind table");
        auto* functions = module.at<RUNTIME_FUNCTION>(directory.VirtualAddress, directory.Size / sizeof(RUNTIME_FUNCTION));
        DWORD end = 0;
        for (DWORD i = 0; i < directory.Size / sizeof(RUNTIME_FUNCTION); ++i) {
            check(functions[i].BeginAddress >= end && functions[i].EndAddress > functions[i].BeginAddress &&
                functions[i].EndAddress <= module.size && functions[i].UnwindData < module.size, "Invalid x64 unwind entry");
            end = functions[i].EndAddress;
        }
        check(RtlAddFunctionTable(functions, directory.Size / sizeof(RUNTIME_FUNCTION), address) != 0, "Cannot register the x64 unwind table");
    }
    protect(module, 0, module.size, PAGE_NOACCESS);
    protect(module, 0, optional.SizeOfHeaders, PAGE_READONLY);
    for (const auto& section : sections) {
        const auto size = (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
        const bool execute = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        const bool write = (section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        const bool read = (section.Characteristics & IMAGE_SCN_MEM_READ) != 0;
        protect(module, section.VirtualAddress, size, execute ? (write ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ) :
            write ? PAGE_READWRITE : read ? PAGE_READONLY : PAGE_NOACCESS);
    }
    FlushInstructionCache(GetCurrentProcess(), module.base, module.size);
    module.ready = true;
    return result;
}

Module* load(const std::wstring& requested, bool main)
{
    check(!requested.empty(), "Empty DLL name");
    const auto name = canonical(module_name(requested));
    if (auto* existing = find(name)) {
        check(!existing->failed, "A previous load of this image failed");
        return existing;
    }
    // Built-in Wine/WANI modules have priority over application copies, including
    // explicit System32 paths. The host loader never resolves a guest import.
    if (!main) if (auto* module = builtin(name)) return module;
    const bool path = requested.find_first_of(L"/\\:") != requested.npos;
    const auto image = path ? requested : application_directory + wide(name);
    auto bytes = read_file(image);
    return map_image(image, bytes.data(), bytes.size(), main);
}

void install_tls(Module& module)
{
    if (module.tls_index == MAXDWORD || thread_tls[module.tls_index]) return;
    const auto bytes = module.tls_data.size() + module.tls_zero;
    std::uintptr_t block = 0;
    check(memory->reserve(block, ((std::max)(bytes, std::size_t{1}) + 4095) & ~std::size_t{4095}, PAGE_READWRITE, true) >= 0,
        "Cannot allocate static TLS within its memory budget");
    memcpy(reinterpret_cast<void*>(block), module.tls_data.data(), module.tls_data.size());
    thread_tls[module.tls_index] = reinterpret_cast<void*>(block);
    tls_storage.push_back(block);
}
void initialize(Module& module)
{
    check(module.ready && !module.failed, "Cannot initialize an incomplete image");
    if (module.builtin || module.initialized || module.initializing) return;
    module.initializing = true;
    for (auto* dependency : module.dependencies) initialize(*dependency);
    install_tls(module);
    for (auto callback : module.callbacks) {
        const GuestScope guest;
        callback(module.base, DLL_PROCESS_ATTACH, nullptr);
    }
    if (module.dll && module.entry) {
        const auto entry = reinterpret_cast<BOOL (WINAPI*)(HINSTANCE, DWORD, void*)>(module.base + module.entry);
        BOOL initialized;
        { const GuestScope guest; initialized = entry(reinterpret_cast<HINSTANCE>(module.base), DLL_PROCESS_ATTACH, nullptr); }
        if (!initialized) { module.failed = true; fail("Guest DLL initialization failed"); }
    }
    module.initialized = true;
    module.initializing = false;
    initialized_modules.push_back(&module);
}

extern "C" NTSTATUS NTAPI wani_native_ldr_load(wchar_t*, ULONG*, UNICODE_STRING* name, HMODULE* result)
{
    const HostScope host;
    if (!name || !result || (name->Length & 1) || !name->Buffer) return static_cast<NTSTATUS>(0xc000000du);
    try {
        std::lock_guard<std::recursive_mutex> lock(loader_lock);
        auto* module = load(std::wstring(name->Buffer, name->Length / sizeof(wchar_t)));
        initialize(*module);
        *result = reinterpret_cast<HMODULE>(module->base);
        return 0;
    } catch (...) { return static_cast<NTSTATUS>(0xc0000135u); }
}
extern "C" NTSTATUS NTAPI wani_native_ldr_get(wchar_t*, ULONG*, UNICODE_STRING* name, HMODULE* result)
{
    const HostScope host;
    if (!name || !result || (name->Length & 1) || !name->Buffer) return static_cast<NTSTATUS>(0xc000000du);
    try {
        std::lock_guard<std::recursive_mutex> lock(loader_lock);
        const std::wstring path(name->Buffer, name->Length / sizeof(wchar_t));
        auto* module = find(canonical(module_name(path)));
        if (!module) module = builtin(canonical(module_name(path)));
        if (!module) return static_cast<NTSTATUS>(0xc0000135u);
        *result = reinterpret_cast<HMODULE>(module->base);
        return 0;
    } catch (...) { return static_cast<NTSTATUS>(0xc0000135u); }
}
extern "C" NTSTATUS NTAPI wani_native_ldr_proc(HMODULE image, ANSI_STRING* name, ULONG ordinal, void** result)
{
    const HostScope host;
    if (!result || (!name && ordinal > UINT16_MAX)) return static_cast<NTSTATUS>(0xc000000du);
    try {
        std::lock_guard<std::recursive_mutex> lock(loader_lock);
        auto* module = handle(reinterpret_cast<std::uintptr_t>(image));
        if (!module) return static_cast<NTSTATUS>(0xc0000008u);
        const std::string symbol = name ? std::string(name->Buffer, name->Length) : std::string{};
        *result = reinterpret_cast<void*>(resolve(*module, name ? symbol.c_str() : reinterpret_cast<const char*>(static_cast<std::uintptr_t>(ordinal))));
        return *result ? 0 : static_cast<NTSTATUS>(0xc000007au);
    } catch (...) { return static_cast<NTSTATUS>(0xc000007au); }
}
extern "C" NTSTATUS NTAPI wani_native_ldr_unload(HMODULE image)
{
    const HostScope host;
    std::lock_guard<std::recursive_mutex> lock(loader_lock);
    return handle(reinterpret_cast<std::uintptr_t>(image)) ? 0 : static_cast<NTSTATUS>(0xc0000008u);
}
}

bool pe_target() { return enabled; }
void select_pe_target() { enabled = true; }
void pe_input(GuestVm& vm, const unsigned char* bytes, std::size_t length)
{
    memory = &vm; input = bytes; input_bytes = length;
}
void pe_thread_enter()
{
    if (!enabled) return;
    try {
        std::unique_lock<std::recursive_mutex> lock(loader_lock);
        ready_condition.wait(lock, [] { return pe_ready; });
        std::uintptr_t vector = 0;
        check(memory->reserve(vector, 4096, PAGE_READWRITE, true) >= 0, "Cannot allocate the static TLS vector");
        thread_tls = reinterpret_cast<void**>(vector);
        const auto* original = reinterpret_cast<void**>(__readgsqword(0x58));
        for (DWORD i = 0; i <= _tls_index; ++i) thread_tls[i] = original[i];
        for (auto& module : modules) install_tls(*module);
        prepare_thread(wani_native_guest_teb(), thread_tls);
        ++active_threads;
        const auto initialized = initialized_modules;
        for (auto* module : initialized) {
            for (auto callback : module->callbacks) {
                const GuestScope guest;
                callback(module->base, DLL_THREAD_ATTACH, nullptr);
            }
            if (module->dll && !module->builtin && module->entry) {
                const GuestScope guest;
                reinterpret_cast<BOOL (WINAPI*)(HINSTANCE, DWORD, void*)>(module->base + module->entry)(
                    reinterpret_cast<HINSTANCE>(module->base), DLL_THREAD_ATTACH, nullptr);
            }
        }
    } catch (const std::exception& error) {
        wani_control_failure(reinterpret_cast<const unsigned char*>(error.what()), strlen(error.what()));
    }
}
void pe_thread_notifications()
{
    if (!enabled || !thread_tls) return;
    const HostScope host;
    std::lock_guard<std::recursive_mutex> lock(loader_lock);
    const auto initialized = initialized_modules;
    for (auto iterator = initialized.rbegin(); iterator != initialized.rend(); ++iterator) {
        auto& module = **iterator;
        if (module.dll && !module.builtin && module.entry) {
            const GuestScope guest;
            reinterpret_cast<BOOL (WINAPI*)(HINSTANCE, DWORD, void*)>(module.base + module.entry)(
                reinterpret_cast<HINSTANCE>(module.base), DLL_THREAD_DETACH, nullptr);
        }
        for (auto callback : module.callbacks) {
            const GuestScope guest;
            callback(module.base, DLL_THREAD_DETACH, nullptr);
        }
    }
}
void pe_thread_leave()
{
    if (!enabled || !thread_tls) return;
    const HostScope host;
    std::lock_guard<std::recursive_mutex> lock(loader_lock);
    clear_thread();
    for (const auto address : tls_storage) memory->release(address);
    tls_storage.clear();
    memory->release(reinterpret_cast<std::uintptr_t>(thread_tls));
    thread_tls = nullptr;
    --active_threads;
}
void pe_process_exit()
{
    if (!enabled || !thread_tls) return;
    const HostScope host;
    std::lock_guard<std::recursive_mutex> lock(loader_lock);
    if (exiting) return;
    exiting = true;
    const auto initialized = initialized_modules;
    for (auto iterator = initialized.rbegin(); iterator != initialized.rend(); ++iterator) {
        auto& module = **iterator;
        if (module.dll && module.entry) {
            const GuestScope guest;
            reinterpret_cast<BOOL (WINAPI*)(HINSTANCE, DWORD, void*)>(module.base + module.entry)(
                reinterpret_cast<HINSTANCE>(module.base), DLL_PROCESS_DETACH, reinterpret_cast<void*>(1));
        }
        for (auto callback : module.callbacks) {
            const GuestScope guest;
            callback(module.base, DLL_PROCESS_DETACH, reinterpret_cast<void*>(1));
        }
    }
}
int pe_main(int, char** arguments)
{
    try {
        const auto path = wide(arguments[0]);
        const auto separator = path.find_last_of(L"/\\");
        application_directory = separator == path.npos ? L"" : path.substr(0, separator + 1);
        next_tls = _tls_index + 1;
        check(next_tls < 256, "Worker TLS index exceeds the native PE limit");
        Module* module;
        {
            const std::lock_guard<std::recursive_mutex> lock(loader_lock);
            module = map_image(path, input, input_bytes, true);
        }
        check(module->entry != 0, "EXE has no entry point");
        check(wani_native_image_base(module->base, path.c_str()) != 0, "Cannot initialize guest process parameters");
        std::uintptr_t vector = 0;
        check(memory->reserve(vector, 4096, PAGE_READWRITE, true) >= 0, "Cannot allocate the static TLS vector");
        thread_tls = reinterpret_cast<void**>(vector);
        auto* original_tls = reinterpret_cast<void**>(__readgsqword(0x58));
        for (DWORD i = 0; i <= _tls_index; ++i) thread_tls[i] = original_tls[i];
        for (auto& item : modules) install_tls(*item);
        prepare_thread(wani_native_guest_teb(), thread_tls);
        {
            const std::lock_guard<std::recursive_mutex> lock(loader_lock);
            pe_ready = true;
            ready_condition.notify_all();
            initialize(*module);
        }
        int result;
        {
            const GuestScope guest;
            result = reinterpret_cast<int (*)(void*)>(module->base + module->entry)(reinterpret_cast<void*>(__readgsqword(0x60)));
        }
        { const GuestScope guest; guest_wani_finish_guest(); }
        pe_process_exit();
        clear_thread();
        return result;
    } catch (const std::exception& error) {
        const HostScope host;
        wani_control_failure(reinterpret_cast<const unsigned char*>(error.what()), strlen(error.what()));
    }
}
}

extern "C" int wani_native_pe_enabled() { return wani::host::native::pe_target() && wani::host::native::application; }
extern "C" std::uint32_t wani_native_module(unsigned operation, std::uintptr_t value, const void* name, std::uintptr_t* result)
{
    using namespace wani::host::native;
    const HostScope host;
    try {
        const std::lock_guard<std::recursive_mutex> lock(loader_lock);
        Module* module = nullptr;
        if (operation <= 1) {
            if (!name) module = operation == 0 ? application : nullptr;
            else {
                const auto* text = static_cast<const wchar_t*>(name);
                if (operation == 1) { module = load(text); initialize(*module); }
                else {
                    const auto canonical_name = canonical(module_name(text));
                    module = find(canonical_name);
                    if (!module) module = builtin(canonical_name);
                }
            }
            if (!module) return ERROR_MOD_NOT_FOUND;
            *result = reinterpret_cast<std::uintptr_t>(module->base);
        } else {
            module = operation == 4 && !value ? application : handle(value);
            if (!module) return ERROR_INVALID_HANDLE;
            if (operation == 2) {
                *result = resolve(*module, static_cast<const char*>(name));
                if (!*result) return ERROR_PROC_NOT_FOUND;
            } else if (operation == 3) *result = 1; // Modules remain pinned until process exit.
            else if (operation == 4) {
                struct Request { wchar_t* output; DWORD capacity; };
                const auto& request = *static_cast<const Request*>(name);
                if (!request.output || !request.capacity) return ERROR_INSUFFICIENT_BUFFER;
                const auto copied = (std::min)(module->path.size(), std::size_t{request.capacity - 1});
                memcpy(request.output, module->path.data(), copied * sizeof(wchar_t));
                request.output[copied] = 0;
                *result = copied;
                if (copied != module->path.size()) { *result = request.capacity; return ERROR_INSUFFICIENT_BUFFER; }
            }
            else return ERROR_INVALID_PARAMETER;
        }
        return 0;
    } catch (...) { return ERROR_MOD_NOT_FOUND; }
}

extern "C" void wani_native_thread_notifications()
{
    wani::host::native::pe_thread_notifications();
}
