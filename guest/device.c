/* SPDX-License-Identifier: Apache-2.0 */
#include "device.h"
#include "winioctl.h"
#include "ntddstor.h"
#include "common/file_modes.h"

static BOOL equal(const UNICODE_STRING* name, const WCHAR* text)
{
    const size_t n = wcslen(text);
    return name->Length == n * 2 && !wcsnicmp(name->Buffer, text, n);
}

USHORT wani_nt_dos_prefix_bytes(const UNICODE_STRING* name)
{
    if (!name || !name->Buffer || (name->Length & 1)) return 0;
    if (name->Length >= 8 && !wcsnicmp(name->Buffer, L"\\??\\", 4)) return 8;
    if (name->Length >= 24 && !wcsnicmp(name->Buffer, L"\\DosDevices\\", 12)) return 24;
    return 0;
}

ULONG wani_device_name(const UNICODE_STRING* name)
{
    if (!name || !name->Buffer || (name->Length & 1)) return 0;
    UNICODE_STRING global;
    if (name->Length >= 30 && !wcsnicmp(name->Buffer, L"\\??\\GLOBALROOT\\", 15)) {
        global = (UNICODE_STRING){name->Length - 28, name->Length - 28, name->Buffer + 14};
        name = &global;
    }
    if (equal(name, L"\\Device\\Null")) return DevNull;
    if (equal(name, L"\\Device\\NamedPipe") || equal(name, L"\\Device\\NamedPipe\\")) return DevPipe;
    if (equal(name, L"\\Device\\MountPointManager")) return DevMount;
    if (equal(name, L"\\Device\\KsecDD")) return DevKsec;
    if (equal(name, L"\\Device\\ConDrv") || equal(name, L"\\Device\\ConDrv\\Connect")) return DevConsole;
    if (equal(name, L"\\Device\\ConDrv\\Input")) return DevInput;
    if (equal(name, L"\\Device\\ConDrv\\Output")) return DevOutput;
    const WCHAR volume = wani_nt_device_volume(name);
    if (volume) return volume;
    const USHORT prefix = wani_nt_dos_prefix_bytes(name);
    if (!prefix) return 0;
    UNICODE_STRING tail = {name->Length - prefix, name->Length - prefix, name->Buffer + prefix / 2};
    if (tail.Length == 4 && tail.Buffer[1] == ':') return wani_drive_letter(tail.Buffer[0]);
    if (tail.Length == 88) return wani_volume_letter(name->Buffer, name->Length / 2);
    if (equal(&tail, L"NUL")) return DevNull;
    if (equal(&tail, L"CON")) return DevCon;
    if (equal(&tail, L"CONIN$")) return DevInput;
    if (equal(&tail, L"CONOUT$")) return DevOutput;
    if (equal(&tail, L"ConDrv")) return DevConsole;
    if (equal(&tail, L"KsecDD")) return DevKsec;
    if (equal(&tail, L"MountPointManager")) return DevMount;
    if (equal(&tail, L"pipe") || equal(&tail, L"pipe\\")) return DevPipe;
    return 0;
}

static NTSTATUS copy_result(const void* data, ULONG bytes, void* out, ULONG size, ULONG_PTR* written)
{
    if (size < bytes) return STATUS_BUFFER_TOO_SMALL;
    memcpy(out, data, bytes);
    *written = bytes;
    return STATUS_SUCCESS;
}

static NTSTATUS disk_control(const DeviceControl* r, uint32_t id, void* out, ULONG size, ULONG_PTR* written)
{
    NTSTATUS status;
    switch (r->code) {
    case IOCTL_STORAGE_GET_DEVICE_NUMBER: {
        const UNICODE_STRING* root = wani_nt_root_name(r->device);
        ULONG device_number = r->device - 'A';
        if (root) {
            device_number = 0;
            for (unsigned i = 22; i < root->Length / 2; ++i) device_number = device_number * 10 + root->Buffer[i] - '0';
        }
        const STORAGE_DEVICE_NUMBER number = {FILE_DEVICE_DISK, device_number, 1};
        return copy_result(&number, sizeof(number), out, size, written);
    }
    case IOCTL_DISK_IS_WRITABLE: {
        uint32_t writable;
        status = wani_io_query(id, WANI_QUERY_VOLUME, WANI_VOLUME_WRITABLE, &writable);
        if (status) return status;
        return writable ? STATUS_SUCCESS : STATUS_MEDIA_WRITE_PROTECTED;
    }
    case IOCTL_DISK_GET_LENGTH_INFO:
    case IOCTL_DISK_GET_DRIVE_GEOMETRY:
    case IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: {
        wani_volume_space space;
        status = wani_io_query(id, WANI_QUERY_VOLUME, WANI_VOLUME_SPACE, &space);
        if (status) return status;
        DISK_GEOMETRY_EX disk = {0};
        disk.Geometry.Cylinders.QuadPart = space.total_units;
        disk.Geometry.TracksPerCylinder = 1;
        disk.Geometry.SectorsPerTrack = space.sectors_per_unit;
        disk.Geometry.BytesPerSector = space.bytes_per_sector;
        disk.Geometry.MediaType = FixedMedia;
        disk.DiskSize.QuadPart = space.total_units * space.sectors_per_unit * space.bytes_per_sector;
        if (r->code == IOCTL_DISK_GET_LENGTH_INFO)
            return copy_result(&disk.DiskSize, sizeof(disk.DiskSize), out, size, written);
        return copy_result(&disk, r->code == IOCTL_DISK_GET_DRIVE_GEOMETRY ?
            sizeof(disk.Geometry) : offsetof(DISK_GEOMETRY_EX, Data), out, size, written);
    }
    case IOCTL_STORAGE_QUERY_PROPERTY: {
        ULONG query[2];
        if (r->input_bytes < sizeof(query)) return STATUS_INVALID_PARAMETER;
        memcpy(query, r->input, sizeof(query));
        if ((query[0] != 0 && query[0] != 1 && query[0] != 6) || query[1] > 1) return STATUS_NOT_SUPPORTED;
        if (query[1]) return STATUS_SUCCESS;
        if (query[0] == 0) {
            const STORAGE_DEVICE_DESCRIPTOR device = {.Version = sizeof(device), .Size = sizeof(device),
                .CommandQueueing = TRUE, .BusType = BusTypeVirtual};
            return copy_result(&device, size < sizeof(device) ? 8 : sizeof(device), out, size, written);
        }
        if (query[0] == 1) {
            const STORAGE_ADAPTER_DESCRIPTOR adapter = {.Version = sizeof(adapter), .Size = sizeof(adapter),
                .MaximumTransferLength = WANI_MAX_TRANSFER_BYTES,
                .MaximumPhysicalPages = WANI_MAX_TRANSFER_BYTES / WANI_VM_PAGE_BYTES + 1,
                .CommandQueueing = TRUE, .BusType = BusTypeVirtual};
            return copy_result(&adapter, size < sizeof(adapter) ? 8 : sizeof(adapter), out, size, written);
        }
        wani_volume_sectors sectors;
        status = wani_io_query(id, WANI_QUERY_VOLUME, WANI_VOLUME_SECTORS, &sectors);
        if (status) return status;
        const ULONG descriptor[7] = {sizeof(descriptor), sizeof(descriptor), 0, 0,
            sectors.logical_bytes, sectors.atomic_bytes, sectors.sector_offset};
        return copy_result(descriptor, size < sizeof(descriptor) ? 8 : sizeof(descriptor), out, size, written);
    }
    default: return wani_mount_control(r, out, size, written);
    }
}

NTSTATUS wani_open_drive_root(ULONG drive, uint32_t* id)
{
    if (!wani_nt_drive_exists(drive)) return STATUS_INVALID_DEVICE_REQUEST;
    char root[WANI_MAX_PATH_BYTES];
    uint32_t length = 0;
    NTSTATUS status = wani_nt_absolute_path(drive, root, &length);
    if (status) return status;
    return (NTSTATUS)wani_open_mode(0, root, length, WANI_OPEN_DIRECTORY_METADATA |
        WANI_OPEN_SHARE_FLAGS, id);
}

NTSTATUS wani_device_control(const DeviceControl* r, uint32_t id, void* out, ULONG size, ULONG_PTR* written)
{
    *written = 0;
    if ((size && !out) || (r->input_bytes && !r->input)) return STATUS_ACCESS_VIOLATION;
    if (r->device == DevConsole) return wani_console_control(r, out, size, written);
    if (r->device == DevKsec) {
        /* RNG and the no-input RNG_REKEY request use fresh system entropy. */
        if (r->code != 0x390004 && r->code != 0x390008) return STATUS_INVALID_DEVICE_REQUEST;
        if (r->input_bytes) return STATUS_NOT_SUPPORTED;
        if (!size || size > WANI_MAX_TRANSFER_BYTES) return STATUS_INVALID_PARAMETER;
        NTSTATUS status = wani_random_bytes(out, size);
        if (!status) *written = size;
        return status;
    }
    if (r->device == DevMount) return wani_mount_control(r, out, size, written);
    if (!wani_nt_drive_exists(r->device)) return STATUS_INVALID_DEVICE_REQUEST;
    if (id) return disk_control(r, id, out, size, written);
    NTSTATUS status = wani_open_drive_root(r->device, &id);
    if (status) return status;
    status = disk_control(r, id, out, size, written);
    wani_close(id);
    return status;
}
