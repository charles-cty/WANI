/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>
#include <winternl.h>
#include <ntstatus.h>

static int check_section_info(HANDLE file, HANDLE section)
{
    SECTION_BASIC_INFORMATION info = {.Attributes = 123};
    SIZE_T returned = 456;
    if (NtQuerySection(section, SectionBasicInformation, &info, sizeof(info) - 1, &returned) !=
            STATUS_INFO_LENGTH_MISMATCH || returned != 456 || info.Attributes != 123) return 21;
    if (NtQuerySection(section, SectionBasicInformation, &info, sizeof(info), &returned) ||
        returned != sizeof(info) || info.BaseAddress || info.Attributes != SEC_FILE ||
        info.Size.QuadPart != 65539) return 22;

    LARGE_INTEGER size = {.QuadPart = 17};
    HANDLE prefix;
    if (NtCreateSection(&prefix, SECTION_MAP_READ, NULL, &size, PAGE_READONLY, SEC_COMMIT, file)) return 23;
    if (NtQuerySection(prefix, SectionBasicInformation, &info, sizeof(info), NULL) != STATUS_ACCESS_DENIED ||
        info.Size.QuadPart != 65539 || !CloseHandle(prefix)) return 24;
    return 0;
}

static int check_anonymous_flush(void)
{
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4099, NULL);
    if (!section) return 25;
    SECTION_BASIC_INFORMATION info;
    if (NtQuerySection(section, SectionBasicInformation, &info, sizeof(info), NULL) ||
        info.BaseAddress || info.Attributes != SEC_COMMIT || info.Size.QuadPart != 8192) return 26;
    HANDLE query;
    const HANDLE self = GetCurrentProcess();
    if (!DuplicateHandle(self, section, self, &query, SECTION_QUERY, FALSE, 0)) return 68;
    if (MapViewOfFile(query, FILE_MAP_READ, 0, 0, 0) || GetLastError() != ERROR_ACCESS_DENIED) return 69;
    unsigned char* view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    if (!view || !CloseHandle(section)) return 27;
    if (NtQuerySection(query, SectionBasicInformation, &info, sizeof(info), NULL) ||
        info.Size.QuadPart != 8192 || !CloseHandle(query)) return 70;
    view[4095] = 67;
    const void* address = view + 4095;
    SIZE_T bytes = 1;
    IO_STATUS_BLOCK io = {.Information = 123};
    if (NtFlushVirtualMemory(GetCurrentProcess(), &address, &bytes, &io) != STATUS_NOT_MAPPED_DATA ||
        io.Status != STATUS_NOT_MAPPED_DATA || io.Information || address != view || bytes != 1) return 28;
    if (!FlushViewOfFile(view + 4095, 0) || view[4095] != 67 || !UnmapViewOfFile(view)) return 29;
    return 0;
}

static HANDLE open_input(DWORD access)
{
    return CreateFileW(L"input\\mapped.bin", access, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
}

static int check_copy_on_write(HANDLE file)
{
    HANDLE section = CreateFileMappingW(file, NULL, PAGE_WRITECOPY, 0, 0, NULL);
    if (!section) return 34;
    if (MapViewOfFile(section, FILE_MAP_WRITE, 0, 65536, 3) || GetLastError() != ERROR_ACCESS_DENIED) return 35;
    volatile unsigned char* copy = MapViewOfFile(section, FILE_MAP_COPY, 0, 65536, 3);
    volatile const unsigned char* original = MapViewOfFile(section, FILE_MAP_READ, 0, 65536, 3);
    if (!copy || !original || !CloseHandle(section) || copy[2] != 157 || original[2] != 157) return 36;
    copy[2] = 91;
    if (!FlushViewOfFile((const void*)copy, 0) || original[2] != 157 || copy[2] != 91) return 37;
    DWORD previous;
    if (VirtualProtect((void*)copy, 4096, PAGE_READWRITE, &previous)) return 38;
    return UnmapViewOfFile((const void*)copy) && UnmapViewOfFile((const void*)original) ? 0 : 39;
}

int main(int argc, char** argv)
{
    HANDLE file = open_input(GENERIC_READ);
    if (file == INVALID_HANDLE_VALUE) return 1;
    if (argc == 2 && argv[1][0] == 'r') {
        HANDLE readonly = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
        volatile unsigned char* view = MapViewOfFile(readonly, FILE_MAP_READ, 0, 0, 0);
        if (!view) return 74;
        view[0] = 91;
        return 75;
    }
    if (argc == 2 && argv[1][0] == 'q') {
        for (unsigned count = 0; count < 2; ++count) {
            HANDLE section = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
            if (!section || !CloseHandle(section)) return 2;
        }
        if (CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL) ||
            GetLastError() != ERROR_NOT_ENOUGH_QUOTA) return 3;
        return CloseHandle(file) ? 0 : 4;
    }
    if (CreateFileMappingW(file, NULL, PAGE_READWRITE, 0, 0, NULL) ||
        GetLastError() != ERROR_ACCESS_DENIED) return 5;
    if (CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 65540, NULL) ||
        GetLastError() != ERROR_INVALID_PARAMETER) return 6;
    HANDLE metadata = open_input(0);
    if (metadata == INVALID_HANDLE_VALUE) return 7;
    if (CreateFileMappingW(metadata, NULL, PAGE_READONLY, 0, 0, NULL) ||
        GetLastError() != ERROR_ACCESS_DENIED || !CloseHandle(metadata)) return 8;

    const int copy_error = check_copy_on_write(file);
    if (copy_error) return copy_error;
    HANDLE section = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!section) return 9;
    const int section_error = check_section_info(file, section);
    if (section_error) return section_error;
    if (!CloseHandle(file)) return 9;
    if (CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL) ||
        GetLastError() != ERROR_INVALID_HANDLE) return 10;
    if (MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0) ||
        GetLastError() != ERROR_ACCESS_DENIED) return 11;
    if (MapViewOfFile(section, FILE_MAP_READ, 0, 4096, 0) ||
        GetLastError() != ERROR_MAPPED_ALIGNMENT) return 12;
    uintptr_t address = (uintptr_t)UINT64_C(0x300000000);
    if (sizeof(void*) == 4) {
        void* reserved = VirtualAlloc(NULL, 131072, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!reserved || !VirtualFree(reserved, 0, MEM_RELEASE)) return 13;
        address = (uintptr_t)reserved;
    }
    volatile const unsigned char* full = MapViewOfFileEx(section, FILE_MAP_READ, 0, 0, 0, (void*)address);
    if ((uintptr_t)full != address) return 13;
    volatile const unsigned char* suffix = MapViewOfFile(section, FILE_MAP_READ, 0, 65536, 3);
    if (!suffix || !CloseHandle(section)) return 19;
    if (!FlushViewOfFile((const void*)(suffix + 1), 0) ||
        !FlushViewOfFile((const void*)(suffix + 4095), 1)) return 30;
    if (FlushViewOfFile((const void*)(suffix + 4095), 2) || GetLastError() != ERROR_INVALID_ADDRESS) return 31;
    if (FlushViewOfFile((const void*)(suffix + 1), (SIZE_T)-1) || GetLastError() != ERROR_INVALID_PARAMETER) return 32;
    if (full[0] != 37 || full[65535] != 71 || full[65536] != 113 || full[65538] != 157 ||
        suffix[0] != 113 || suffix[2] != 157) return 14;
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery((void*)suffix, &info, sizeof(info)) || info.Protect != PAGE_READONLY ||
        info.Type != MEM_MAPPED) return 15;
    WIN32_MEMORY_REGION_INFORMATION region;
    SIZE_T returned;
    if (!QueryVirtualMemoryInformation(GetCurrentProcess(), (const void*)suffix, MemoryRegionInfo,
            &region, sizeof(region), &returned) || returned != sizeof(region) ||
        region.AllocationBase != (const void*)suffix || region.Private) return 20;
    DWORD previous;
    if (VirtualProtect((void*)suffix, 4096, PAGE_READWRITE, &previous)) return 16;
    if (!UnmapViewOfFile((void*)full) || suffix[2] != 157 || !UnmapViewOfFile((void*)suffix)) return 17;
    void* replacement = VirtualAlloc((void*)address, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if ((uintptr_t)replacement != address || *(volatile unsigned char*)replacement ||
        !VirtualFree(replacement, 0, MEM_RELEASE)) return 18;
    if (FlushViewOfFile(replacement, 0) || GetLastError() != ERROR_INVALID_ADDRESS) return 33;
    return check_anonymous_flush();
}
