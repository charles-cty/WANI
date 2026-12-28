#include <windows.h>
#include <winternl.h>
#include <winioctl.h>

typedef struct VolumeDevice {
    ULONG type, characteristics;
} VolumeDevice;
typedef LONG (WINAPI* QueryVolume)(HANDLE, IO_STATUS_BLOCK*, void*, ULONG, ULONG);
static QueryVolume query_volume;
static VolumeDevice simulated;

static LONG WINAPI simulate_volume(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer, ULONG bytes, ULONG kind)
{
    const LONG status = query_volume(handle, io, buffer, bytes, kind);
    if (!status && kind == 4 && bytes >= sizeof(simulated)) *(VolumeDevice*)buffer = simulated;
    return status;
}

static ULONG_PTR* volume_import(HMODULE module)
{
    BYTE* base = (BYTE*)module;
    const IMAGE_DOS_HEADER* dos = (const void*)base;
    const IMAGE_NT_HEADERS* nt = (const void*)(base + dos->e_lfanew);
    const IMAGE_IMPORT_DESCRIPTOR* descriptor = (const void*)(base +
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    for (; descriptor->Name; ++descriptor) {
        if (!descriptor->OriginalFirstThunk) continue;
        const IMAGE_THUNK_DATA* name = (const void*)(base + descriptor->OriginalFirstThunk);
        IMAGE_THUNK_DATA* address = (void*)(base + descriptor->FirstThunk);
        for (; name->u1.AddressOfData; ++name, ++address) {
            if (IMAGE_SNAP_BY_ORDINAL(name->u1.Ordinal)) continue;
            const IMAGE_IMPORT_BY_NAME* imported = (const void*)(base + name->u1.AddressOfData);
            if (!lstrcmpA((const char*)imported->Name, "NtQueryVolumeInformationFile")) return &address->u1.Function;
        }
    }
    return NULL;
}

static int check_types(const WCHAR* root)
{
    const struct { ULONG type, characteristics; UINT expected; } cases[] = {
        {FILE_DEVICE_DISK, 0, DRIVE_FIXED},
        {FILE_DEVICE_DISK, 1, DRIVE_REMOVABLE},
        {FILE_DEVICE_DISK, 0x10, DRIVE_REMOTE},
        {FILE_DEVICE_DISK, 0x11, DRIVE_REMOTE},
        {FILE_DEVICE_DISK_FILE_SYSTEM, 0, DRIVE_FIXED},
        {FILE_DEVICE_DISK_FILE_SYSTEM, 1, DRIVE_REMOVABLE},
        {FILE_DEVICE_DISK_FILE_SYSTEM, 0x10, DRIVE_REMOTE},
        {FILE_DEVICE_CD_ROM, 1, DRIVE_CDROM},
        {FILE_DEVICE_CD_ROM_FILE_SYSTEM, 0, DRIVE_CDROM},
        {FILE_DEVICE_NETWORK_FILE_SYSTEM, 0, DRIVE_REMOTE},
        {FILE_DEVICE_VIRTUAL_DISK, 0, DRIVE_RAMDISK},
        {FILE_DEVICE_UNKNOWN, 0, DRIVE_UNKNOWN}
    };
    ULONG_PTR* imported = volume_import(GetModuleHandleW(L"kernelbase.dll"));
    DWORD protection;
    if (!imported || !VirtualProtect(imported, sizeof(*imported), PAGE_READWRITE, &protection)) return 10;
    query_volume = (QueryVolume)*imported;
    *imported = (ULONG_PTR)simulate_volume;
    const char narrow[] = {(char)root[0], ':', '\\', 0};
    int result = 0;
    for (unsigned index = 0; index < ARRAYSIZE(cases); ++index) {
        simulated.type = cases[index].type;
        simulated.characteristics = cases[index].characteristics;
        if (GetDriveTypeW(root) != cases[index].expected || GetDriveTypeA(narrow) != cases[index].expected ||
            GetDriveTypeW(NULL) != cases[index].expected) {
            result = 20 + index;
            break;
        }
    }
    *imported = (ULONG_PTR)query_volume;
    DWORD ignored;
    if (!VirtualProtect(imported, sizeof(*imported), protection, &ignored)) return 11;
    return result;
}

int pe_start(void)
{
    WCHAR root[MAX_PATH];
    if (!GetCurrentDirectoryW(ARRAYSIZE(root), root) || root[1] != ':') return 1;
    root[3] = 0;
    const WCHAR* command = GetCommandLineW();
    for (; *command; ++command) if (command[0] == ' ' && command[1] == 's') return check_types(root);
    HANDLE handle = CreateFileW(root, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return 2;
    VolumeDevice device;
    IO_STATUS_BLOCK io;
    query_volume = (QueryVolume)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryVolumeInformationFile");
    if (!query_volume || query_volume(handle, &io, &device, sizeof(device), 4)) return 3;
    if (!CloseHandle(handle)) return 4;
    const char narrow[] = {(char)root[0], ':', '\\', 0};
    const DWORD result[] = {device.type, device.characteristics, GetDriveTypeW(root), GetDriveTypeA(narrow), GetDriveTypeW(NULL)};
    DWORD written;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), result, sizeof(result), &written, NULL) &&
        written == sizeof(result) ? 0 : 5;
}
