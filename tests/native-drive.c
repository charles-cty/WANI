#include <windows.h>
#include <winternl.h>

typedef struct VolumeDevice {
    ULONG type, characteristics;
} VolumeDevice;
typedef LONG (WINAPI* QueryVolume)(HANDLE, IO_STATUS_BLOCK*, void*, ULONG, ULONG);
typedef UINT (WINAPI* DriveTypeW)(const WCHAR*);
typedef UINT (WINAPI* DriveTypeA)(const char*);

static int check_shared(const WCHAR* root)
{
    void* (*bridge)(unsigned) = (void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), (const char*)(ULONG_PTR)4096);
    DriveTypeW shared = bridge ? (DriveTypeW)bridge(16) : NULL;
    if (!shared) return 10;
    const UINT expected = shared(root);
    const char narrow[] = {(char)root[0], ':', '\\', 0};
    const WCHAR* modules[] = {L"kernel32.dll", L"kernelbase.dll"};
    for (unsigned index = 0; index < ARRAYSIZE(modules); ++index) {
        HMODULE module = LoadLibraryW(modules[index]);
        DriveTypeW wide = (DriveTypeW)GetProcAddress(module, "GetDriveTypeW");
        DriveTypeA ansi = (DriveTypeA)GetProcAddress(module, "GetDriveTypeA");
        if (!wide || !ansi || wide(root) != expected || ansi(narrow) != expected ||
            wide(NULL) != expected || ansi(NULL) != expected) return 11 + index;
    }
    WCHAR missing[] = L"Z:\\";
    const DWORD drives = GetLogicalDrives();
    while (missing[0] >= 'A' && (drives & (1u << (missing[0] - 'A')))) --missing[0];
    if (missing[0] >= 'A' && (shared(missing) != DRIVE_NO_ROOT_DIR ||
        GetDriveTypeW(missing) != DRIVE_NO_ROOT_DIR)) return 13;
    return 0;
}

int pe_start(void)
{
    WCHAR root[MAX_PATH];
    if (!GetCurrentDirectoryW(ARRAYSIZE(root), root) || root[1] != ':') return 1;
    root[3] = 0;
    const WCHAR* command = GetCommandLineW();
    for (; *command; ++command) if (command[0] == ' ' && command[1] == 's') return check_shared(root);
    HANDLE handle = CreateFileW(root, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return 2;
    struct { VolumeDevice device; ULONG guard; } result_device = {{0, 0}, 0x12345678};
    IO_STATUS_BLOCK io;
    QueryVolume query_volume = (QueryVolume)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryVolumeInformationFile");
    if (!query_volume || query_volume(handle, &io, &result_device.device, sizeof(result_device.device), 4) ||
        io.Information != sizeof(result_device.device) || result_device.guard != 0x12345678) return 3;
    if (!CloseHandle(handle)) return 4;
    const char narrow[] = {(char)root[0], ':', '\\', 0};
    const DWORD result[] = {result_device.device.type, result_device.device.characteristics,
        GetDriveTypeW(root), GetDriveTypeA(narrow), GetDriveTypeW(NULL)};
    DWORD written;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), result, sizeof(result), &written, NULL) &&
        written == sizeof(result) ? 0 : 5;
}
