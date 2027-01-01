/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <wani-pe.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

static int devices(void)
{
    DWORD count;
    BYTE data[128];
    HANDLE file = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && GetFileType(file) == FILE_TYPE_CHAR);
    CHECK(WriteFile(file, "ABC", 3, &count, NULL) && count == 3);
    CHECK(ReadFile(file, data, sizeof(data), &count, NULL) && !count);
    HANDLE copy;
    CHECK(DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(CloseHandle(file) && WriteFile(copy, "A", 1, &count, NULL) && count == 1 && CloseHandle(copy));

    UNICODE_STRING path = RTL_CONSTANT_STRING(L"\\Device\\Null");
    OBJECT_ATTRIBUTES attr;
    InitializeObjectAttributes(&attr, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    CHECK(!NtOpenFile(&file, FILE_GENERIC_WRITE, &attr, &io, 0, FILE_NON_DIRECTORY_FILE));
    CHECK(NtReadFile(file, NULL, NULL, NULL, &io, data, 1, NULL, NULL) == (NTSTATUS)0xc0000022);
    CHECK(NtWriteFile(file, NULL, NULL, NULL, &io, data, sizeof(data), NULL, NULL) == 0x103);
    CHECK(WaitForSingleObject(file, 3000) == WAIT_OBJECT_0 && !io.Status && io.Information == sizeof(data));
    CHECK(CloseHandle(file));
    file = CreateFileW(L"C:\\NUL:", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && GetFileType(file) == FILE_TYPE_CHAR && CloseHandle(file));

    file = CreateFileW(L"\\\\.\\KsecDD", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(DeviceIoControl(file, 0x390008, NULL, 0, data, 48, &count, NULL) && count == 48);
    CHECK(DeviceIoControl(file, 0x390004, NULL, 0, data + 48, 48, &count, NULL) && count == 48);
    CHECK(memcmp(data, data + 48, 48) && !DeviceIoControl(file, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, &count, NULL));
    CHECK(CloseHandle(file));

    file = CreateFileW(L"\\\\.\\ConDrv", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    ULONG_PTR pid = 0;
    CHECK(DeviceIoControl(file, 0x500023, NULL, 0, &pid, sizeof(pid), &count, NULL) && pid && !count);
    struct Buffer { ULONG size; void* data; };
    ULONG msg[4] = {0x1000008, 2};
    USHORT lang = 0;
    struct { HANDLE handle; ULONG in, out; struct Buffer records[2]; } request =
        {NULL, 1, 1, {{10, msg}, {2, &lang}}};
    CHECK(DeviceIoControl(file, 0x500016, &request, sizeof(request), NULL, 0, &count, NULL) && lang == 0x409);
    request.out = 2;
    CHECK(!DeviceIoControl(file, 0x500016, &request, sizeof(request), NULL, 0, &count, NULL));
    CHECK(CloseHandle(file));
    return 0;
}

static void WINAPI on_control(void* context, IO_STATUS_BLOCK* io, ULONG reserved)
{
    (void)reserved;
    if (!io->Status && io->Information == 12) *(DWORD*)context = GetCurrentThreadId();
}

static int pe_device(HANDLE disk, DWORD bits, BOOL overlapped)
{
    wani_pe_context context = {.address_bits = bits};
    uint64_t encoded, status;
    CHECK(!wani_pe_encode_handle(bits, (uintptr_t)disk, &encoded));
    const uint32_t control = wani_pe_find_export("ntdll.dll", "NtDeviceIoControlFile", bits);
    ULONG number[3] = {0};
    uint64_t io[3] = {UINT64_MAX, UINT64_MAX, UINT64_MAX};
    const uint64_t args[] = {encoded, 0, 0, 0, (uintptr_t)io, IOCTL_STORAGE_GET_DEVICE_NUMBER,
        0, 0, (uintptr_t)number, sizeof(number)};
    CHECK(!wani_pe_invoke(&context, control, args, ARRAYSIZE(args), &status));
    if (overlapped && bits != sizeof(void*) * 8) {
        CHECK(status == 0xc00000bbu && !number[0]);
        return 0;
    }
    if (overlapped) CHECK(status == 0x103 && WaitForSingleObject(disk, 3000) == WAIT_OBJECT_0);
    else CHECK(!status);
    CHECK(number[0] == FILE_DEVICE_DISK && number[1] == 2);
    uint64_t transferred = 0;
    memcpy(&transferred, (BYTE*)io + bits / 8, bits / 8);
    CHECK(!(ULONG)io[0] && transferred == sizeof(number) && io[bits / 32] == UINT64_MAX);
    return 0;
}

static int volumes(void)
{
    WCHAR name[64], path[128];
    DWORD count;
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", name, ARRAYSIZE(name)));
    CHECK(wcslen(name) == 49 && !wcsncmp(name, L"\\\\?\\Volume{", 11));
    CHECK(GetVolumePathNamesForVolumeNameW(name, path, ARRAYSIZE(path), &count));
    CHECK(count == 5 && !wcscmp(path, L"C:\\") && !path[4]);
    HANDLE search = FindFirstVolumeW(path, ARRAYSIZE(path));
    CHECK(search != INVALID_HANDLE_VALUE && !wcscmp(path, name));
    CHECK(!FindNextVolumeW(search, path, ARRAYSIZE(path)) && GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindVolumeClose(search));
    name[48] = 0;
    HANDLE disk = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(disk != INVALID_HANDLE_VALUE && GetFileType(disk) == FILE_TYPE_DISK);
    CHECK(DeviceIoControl(disk, FSCTL_IS_VOLUME_MOUNTED, NULL, 0, NULL, 0, &count, NULL) && !count);
    CHECK(!pe_device(disk, 32, FALSE) && !pe_device(disk, 64, FALSE));
    IO_STATUS_BLOCK io;
    FILE_FS_SIZE_INFORMATION space;
    CHECK(!NtQueryVolumeInformationFile(disk, &io, &space, sizeof(space), FileFsSizeInformation));
    CHECK(io.Information == sizeof(space) && space.TotalAllocationUnits.QuadPart > 0);
    DWORD serial, flags, maximum;
    WCHAR filesystem_name[256];
    CHECK(GetVolumeInformationByHandleW(disk, NULL, 0, &serial, &maximum, &flags,
        filesystem_name, ARRAYSIZE(filesystem_name)) && maximum && filesystem_name[0]);
    unsigned char filesystem_data[sizeof(FILE_FS_ATTRIBUTE_INFORMATION) + sizeof(filesystem_name)];
    FILE_FS_ATTRIBUTE_INFORMATION* filesystem = (void*)filesystem_data;
    CHECK(!NtQueryVolumeInformationFile(disk, &io, filesystem_data, sizeof(filesystem_data), FileFsAttributeInformation));
    CHECK(filesystem->FileSystemAttributes == flags && filesystem->MaximumComponentNameLength == (LONG)maximum &&
        filesystem->FileSystemNameLength == wcslen(filesystem_name) * sizeof(WCHAR) &&
        !memcmp(filesystem->FileSystemName, filesystem_name, filesystem->FileSystemNameLength));
    const ULONG full_name_bytes = filesystem->FileSystemNameLength;
    const ULONG short_bytes = offsetof(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName) + full_name_bytes - sizeof(WCHAR);
    if (short_bytes >= sizeof(FILE_FS_ATTRIBUTE_INFORMATION))
        CHECK(NtQueryVolumeInformationFile(disk, &io, filesystem_data, short_bytes, FileFsAttributeInformation) ==
            (NTSTATUS)0x80000005 && filesystem->FileSystemNameLength == full_name_bytes && io.Information == short_bytes);
    LARGE_INTEGER length;
    CHECK(DeviceIoControl(disk, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &length, 8, &count, NULL) && count == 8);
    DISK_GEOMETRY_EX geometry;
    CHECK(DeviceIoControl(disk, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, &geometry, sizeof(geometry), &count, NULL));
    CHECK(geometry.DiskSize.QuadPart == length.QuadPart && length.QuadPart > 0);
    CHECK(!DeviceIoControl(disk, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, &count, NULL));
    CHECK(GetLastError() == ERROR_WRITE_PROTECT);
    ULONG values[32];
    ULONG alignment[] = {6, 0};
    CHECK(!DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, alignment, 4, values, sizeof(values), &count, NULL));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, alignment, 8, values, 7, &count, NULL));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    for (int i = 0; i < 3; ++i) {
        ULONG query[] = {i == 2 ? 6 : i, 0, 0};
        CHECK(DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, query, sizeof(query), values, 8, &count, NULL));
        CHECK(count == 8 && values[1] > 8 && values[1] <= sizeof(values));
        CHECK(DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, query, sizeof(query), values, sizeof(values), &count, NULL));
        CHECK(count == values[1]);
        query[1] = 1;
        CHECK(DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, query, sizeof(query), NULL, 0, &count, NULL) && !count);
    }
    CHECK(DeviceIoControl(disk, 0x4d0008, NULL, 0, path, sizeof(path), &count, NULL));
    CHECK(path[0] == 96 && !memcmp(path + 5, name + 4, 88));
    CHECK(CloseHandle(disk));
    disk = CreateFileW(L"\\\\.\\C:", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(disk != INVALID_HANDLE_VALUE);
    CHECK(!pe_device(disk, 32, TRUE) && !pe_device(disk, 64, TRUE));
    DWORD thread = 0;
    CHECK(NtDeviceIoControlFile(disk, NULL, on_control, &thread, &io, IOCTL_STORAGE_GET_DEVICE_NUMBER,
        NULL, 0, values, sizeof(values)) == 0x103);
    CHECK(SleepEx(3000, TRUE) == WAIT_IO_COMPLETION && thread == GetCurrentThreadId());
    HANDLE port = CreateIoCompletionPort(disk, NULL, 45, 0);
    OVERLAPPED op = {.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL)}, *packet;
    CHECK(port && op.hEvent);
    CHECK(!DeviceIoControl(disk, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, values, sizeof(values), NULL, &op));
    CHECK(GetLastError() == ERROR_IO_PENDING);
    ULONG_PTR key;
    CHECK(GetQueuedCompletionStatus(port, &count, &key, &packet, 3000) && key == 45 && packet == &op);
    CHECK(count == 12 && values[0] == FILE_DEVICE_DISK && values[1] == 2 && WaitForSingleObject(op.hEvent, 0) == WAIT_OBJECT_0);
    HANDLE event = op.hEvent;
    op.hEvent = (HANDLE)((ULONG_PTR)event | 1);
    CHECK(!DeviceIoControl(disk, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, values, sizeof(values), NULL, &op));
    CHECK(GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(event, 3000) == WAIT_OBJECT_0);
    CHECK(!op.Internal && op.InternalHigh == 12);
    CHECK(!GetQueuedCompletionStatus(port, &count, &key, &packet, 0) && !packet);
    CHECK(CloseHandle(event) && CloseHandle(disk) && CloseHandle(port));
    return 0;
}

static int views(void)
{
    HANDLE file = CreateFileW(L"output\\mapped.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    DWORD count;
    WCHAR path[128];
    CHECK(DeviceIoControl(file, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, &count, NULL));
    FILE_OBJECTID_BUFFER id, reopened;
    CHECK(!DeviceIoControl(file, FSCTL_GET_OBJECT_ID, NULL, 0, &id, sizeof(id)-1, &count, NULL));
    CHECK(DeviceIoControl(file, FSCTL_GET_OBJECT_ID, NULL, 0, &id, sizeof(id), &count, NULL) && count == sizeof(id));
    CHECK(!DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, NULL, 0, path, sizeof(path), &count, NULL));
    CHECK(GetLastError() == ERROR_NOT_A_REPARSE_POINT);
    CHECK(GetFinalPathNameByHandleW(file, path, ARRAYSIZE(path), VOLUME_NAME_GUID | FILE_NAME_OPENED) > 48);
    CHECK(!wcscmp(path + 48, L"\\output\\mapped.bin"));
    CHECK(WriteFile(file, "hello", 5, &count, NULL));
    HANDLE section = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(section && CloseHandle(file));
    BYTE* view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
    CHECK(view && CloseHandle(section));
    SIZE_T size = 0;
    ULONG_PTR record[64];
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), view + 1, MemoryMappedFilenameInformation,
        record, sizeof(UNICODE_STRING), &size) == (NTSTATUS)0x80000005 && size > sizeof(UNICODE_STRING));
    CHECK(!NtQueryVirtualMemory(GetCurrentProcess(), view, MemoryMappedFilenameInformation, record, size, &size));
    UNICODE_STRING* name = (void*)record;
    WCHAR target[64], expected[128];
    CHECK(QueryDosDeviceW(L"C:", target, ARRAYSIZE(target)));
    wcscpy(expected, target);
    wcscat(expected, L"\\output\\mapped.bin");
    CHECK(name->Buffer == (WCHAR*)(name + 1) && !wcscmp(name->Buffer, expected));
    CHECK(UnmapViewOfFile(view));
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), view, MemoryMappedFilenameInformation, record,
        sizeof(record), &size) == (NTSTATUS)0xc0000141);
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(DeviceIoControl(file, FSCTL_GET_OBJECT_ID, NULL, 0, &reopened, sizeof(reopened), &count, NULL));
    CHECK(!memcmp(&id, &reopened, sizeof(id)) && CloseHandle(file));
    return 0;
}

static DWORD WINAPI echo(void* server)
{
    char data[32];
    DWORD count;
    CHECK(ReadFile(server, data, sizeof(data), &count, NULL) && count == 5);
    CHECK(WriteFile(server, data, 5, &count, NULL) && count == 5);
    return 0;
}

static int pipes(void)
{
    const WCHAR* name = L"\\\\.\\pipe\\device-test";
    HANDLE server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
        1, 64, 64, 25, NULL);
    CHECK(server != INVALID_HANDLE_VALUE && WaitNamedPipeW(name, 50));
    UNICODE_STRING nt_name = RTL_CONSTANT_STRING(L"\\Device\\NamedPipe\\device-test");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &nt_name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE client;
    CHECK(!NtOpenFile(&client, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &attributes, &io, 0, FILE_NON_DIRECTORY_FILE));
    CHECK(client != INVALID_HANDLE_VALUE);
    CHECK(!WaitNamedPipeW(name, 10) && GetLastError() == ERROR_SEM_TIMEOUT);
    ULONG pid;
    CHECK(GetNamedPipeClientProcessId(server, &pid) && pid == GetCurrentProcessId());
    CHECK(GetNamedPipeServerProcessId(client, &pid) && pid == GetCurrentProcessId());
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(client, &mode, NULL, NULL));
    HANDLE port = CreateIoCompletionPort(client, NULL, 88, 0);
    CHECK(port);
    ULONG_PTR key;
    DWORD bytes;
    char data[32], reply[32];
    OVERLAPPED op = {0}, *packet;
    for (int i = 0; i < 3; ++i) {
        CHECK(!TransactNamedPipe(client, "hello", 5, reply, sizeof(reply), &bytes, &op) && GetLastError() == ERROR_IO_PENDING);
        CHECK(ReadFile(server, data, sizeof(data), &bytes, NULL) && bytes == 5 && !memcmp(data, "hello", 5));
        if (!i) {
            CHECK(WriteFile(server, "world", 5, &bytes, NULL));
            CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &packet, 3000) && bytes == 5 && !memcmp(reply, "world", 5));
        } else {
            if (i == 1) CHECK(CancelIoEx(client, &op));
            else CHECK(CloseHandle(client));
            CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &packet, 3000));
            CHECK(GetLastError() == ERROR_OPERATION_ABORTED && bytes == 0);
        }
        CHECK(packet == &op && key == 88);
        CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &packet, 0) && !packet);
    }
    CHECK(CloseHandle(port) && CloseHandle(server));
    server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
        1, 64, 64, 25, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE && SetNamedPipeHandleState(client, &mode, NULL, NULL));
    HANDLE thread = CreateThread(NULL, 0, echo, server, 0, NULL);
    CHECK(thread && TransactNamedPipe(client, "again", 5, reply, sizeof(reply), &bytes, NULL));
    CHECK(bytes == 5 && !memcmp(reply, "again", 5));
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &bytes) && !bytes);
    CHECK(CloseHandle(thread) && CloseHandle(client) && CloseHandle(server));
    return 0;
}

static int paths(void)
{
    CHECK(RtlIsDosDeviceName_U(L"NUL:") == 6);
    CHECK(RtlIsDosDeviceName_U(L"NUL... ") == 6);
    CHECK(!RtlIsDosDeviceName_U(L"NUL.txt") && !RtlIsDosDeviceName_U(L"NUL:stream"));
    CHECK(RtlIsDosDeviceName_U(L"COM\xb9") == 8);
    HANDLE file = CreateFileW(L"\\\\?\\C:\\output\\literal. ", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    file = CreateFileW(L"\\\\.\\C:\\output\\literal. ", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    file = CreateFileW(L"output\\missing\\..\\normal", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    file = CreateFileW(L"\\\\?\\C:\\output\\missing\\..\\normal", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file == INVALID_HANDLE_VALUE);

    WCHAR guid[128];
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", guid, ARRAYSIZE(guid)));
    wcscat(guid, L"output\\normal");
    guid[1] = '?';
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, guid);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    CHECK(!NtOpenFile(&file, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT));
    CHECK(CloseHandle(file));

    RtlInitUnicodeString(&name, L"\\Device\\HarddiskVolume3\\normal");
    CHECK(!NtOpenFile(&file, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT));
    WCHAR final[128];
    CHECK(GetFinalPathNameByHandleW(file, final, ARRAYSIZE(final), VOLUME_NAME_NT));
    CHECK(!wcscmp(final, name.Buffer) && CloseHandle(file));
    RtlInitUnicodeString(&name, L"\\Device\\HarddiskVolume4\\normal");
    CHECK(NtOpenFile(&file, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT) == (NTSTATUS)0xc000003a);
    RtlInitUnicodeString(&name, L"\\Device\\HarddiskVolumeC\\normal");
    CHECK(NtOpenFile(&file, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT) == (NTSTATUS)0xc000003a);
    file = CreateFileW(L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\normal", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    return 0;
}

int main(void)
{
    int status = devices();
    if (!status) status = volumes();
    if (!status) status = views();
    if (!status) status = pipes();
    if (!status) status = paths();
    return status;
}
