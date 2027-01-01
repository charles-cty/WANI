/* SPDX-License-Identifier: Apache-2.0 */
#include "device.h"
#include "winioctl.h"
#include "ddk/mountmgr.h"
#include "nls-profile.h"

#define QUERY_PATH CTL_CODE('m', 12, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define QUERY_PATHS CTL_CODE('m', 13, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define QUERY_ID CTL_CODE('M', 0, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define QUERY_NAME CTL_CODE('M', 2, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* A drive has one virtual volume identity even with nested mount providers. */
void wani_volume_link(WCHAR drive, WCHAR link[49])
{
    const wani_machine* machine = wani_machine_profile();
    if (drive >= 'A' && drive <= 'Z' && machine->volume_guids[drive - 'A'][0]) {
        memcpy(link, machine->volume_guids[drive - 'A'], 49 * sizeof(WCHAR));
        return;
    }
    static const WCHAR pattern[] = L"\\??\\Volume{a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c00}";
    static const WCHAR hex[] = L"0123456789abcdef";
    memcpy(link, pattern, sizeof(pattern));
    link[45] = hex[(drive >> 4) & 15];
    link[46] = hex[drive & 15];
}

WCHAR wani_volume_letter(const WCHAR* name, SIZE_T units)
{
    const SIZE_T prefix = units >= 12 && !wcsnicmp(name, L"\\DosDevices\\", 12) ? 12 : 4;
    if (units < prefix + 44 || wcsnicmp(name + prefix, L"Volume{", 7)) return 0;
    ULONG mask = wani_drive_mask();
    for (WCHAR d = 'A'; d <= 'Z'; ++d, mask >>= 1) {
        WCHAR link[49];
        if (!(mask & 1)) continue;
        wani_volume_link(d, link);
        if (!wcsnicmp(name + prefix, link + 4, 44)) return d;
    }
    return 0;
}

static BOOL valid_field(ULONG size, ULONG pos, USHORT bytes)
{
    return !bytes || (pos >= sizeof(MOUNTMGR_MOUNT_POINT) && pos <= size && bytes <= size - pos);
}

static BOOL matches(const BYTE* input, ULONG pos, USHORT bytes, const WCHAR* text)
{
    return !bytes || (bytes == 2 * wcslen(text) && !wcsnicmp((const WCHAR*)(input + pos), text, bytes / 2));
}

static ULONG append_name(BYTE* data, ULONG* cursor, const WCHAR* name, USHORT* length)
{
    const ULONG pos = *cursor;
    *length = wcslen(name) * 2;
    if (data) memcpy(data + pos, name, *length);
    *cursor += *length;
    return pos;
}

NTSTATUS wani_mount_control(const DeviceControl* request, void* output, ULONG size, ULONG_PTR* actual)
{
    const BYTE* input = request->input;
    const ULONG length = request->input_bytes, code = request->code;
    WCHAR device[49], dos[] = L"\\DosDevices\\X:", link[49];
    if (request->device != DevMount) {
        if (code != QUERY_NAME && code != QUERY_ID) return STATUS_INVALID_DEVICE_REQUEST;
        const UNICODE_STRING* name = wani_nt_volume_name(request->device);
        if (!name) return STATUS_OBJECT_NAME_NOT_FOUND;
        const USHORT bytes = name->Length;
        if (size < 2) return STATUS_BUFFER_TOO_SMALL;
        memcpy(output, &bytes, 2);
        *actual = 2;
        if (size < bytes + 2) return STATUS_BUFFER_OVERFLOW;
        memcpy((BYTE*)output + 2, name->Buffer, bytes);
        *actual += bytes;
        return STATUS_SUCCESS;
    }

    MOUNTMGR_MOUNT_POINT spec = {0};
    if (code == IOCTL_MOUNTMGR_QUERY_POINTS) {
        if (length < sizeof(spec)) return STATUS_INVALID_PARAMETER;
        memcpy(&spec, input, sizeof(spec));
        if (!valid_field(length, spec.SymbolicLinkNameOffset, spec.SymbolicLinkNameLength) ||
            !valid_field(length, spec.DeviceNameOffset, spec.DeviceNameLength) ||
            !valid_field(length, spec.UniqueIdOffset, spec.UniqueIdLength)) return STATUS_INVALID_PARAMETER;
    } else if (code == QUERY_PATH || code == QUERY_PATHS) {
        if (length < 2) return STATUS_INVALID_PARAMETER;
        memcpy(&spec.DeviceNameLength, input, 2);
        spec.DeviceNameOffset = 2;
        if (!spec.DeviceNameLength || spec.DeviceNameLength > length - 2) return STATUS_INVALID_PARAMETER;
    } else return STATUS_INVALID_DEVICE_REQUEST;
    if ((spec.DeviceNameLength | spec.SymbolicLinkNameLength | spec.DeviceNameOffset | spec.SymbolicLinkNameOffset) & 1)
        return STATUS_INVALID_PARAMETER;

    ULONG mask = wani_drive_mask(), count = 0, strings = 0;
    WCHAR selected[52];
    for (WCHAR d = 'A'; d <= 'Z'; ++d, mask >>= 1) {
        if (!(mask & 1)) continue;
        dos[12] = d;
        wani_volume_link(d, link);
        memcpy(device, link, sizeof(device));
        if (!matches(input, spec.DeviceNameOffset, spec.DeviceNameLength, device)) continue;
        if (code != IOCTL_MOUNTMGR_QUERY_POINTS) {
            WCHAR path[] = {d, ':', '\\', 0, 0};
            ULONG bytes = code == QUERY_PATH ? 8 : 10;
            if (size < 4) return STATUS_BUFFER_TOO_SMALL;
            memcpy(output, &bytes, 4);
            *actual = 4;
            if (size < 4 + bytes) return STATUS_BUFFER_OVERFLOW;
            memcpy((BYTE*)output + 4, path, bytes);
            *actual += bytes;
            return STATUS_SUCCESS;
        }
        if (spec.UniqueIdLength && (spec.UniqueIdLength != sizeof(device)-2 ||
            memcmp(input + spec.UniqueIdOffset, device, sizeof(device)-2))) continue;
        for (unsigned i = 0; i < 2; ++i) {
            if (!matches(input, spec.SymbolicLinkNameOffset, spec.SymbolicLinkNameLength, i ? dos : link)) continue;
            selected[count++] = d | (i << 8);
            strings += (i ? sizeof(dos) : sizeof(link)) - 2 + 2 * (sizeof(device)-2);
        }
    }
    if (!count) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (size < 8) return STATUS_BUFFER_TOO_SMALL;
    ULONG cursor = 8 + count * sizeof(spec);
    const ULONG header[] = {cursor + strings, count};
    BYTE* data = output;
    memcpy(data, header, 8);
    *actual = 8;
    if (size < header[0]) return STATUS_BUFFER_OVERFLOW;
    for (ULONG i = 0; i < count; ++i) {
        MOUNTMGR_MOUNT_POINT entry = {0};
        dos[12] = selected[i] & 255;
        wani_volume_link(dos[12], link);
        memcpy(device, link, sizeof(device));
        entry.SymbolicLinkNameOffset = append_name(data, &cursor, selected[i] & 256 ? dos : link, &entry.SymbolicLinkNameLength);
        entry.DeviceNameOffset = append_name(data, &cursor, device, &entry.DeviceNameLength);
        entry.UniqueIdOffset = append_name(data, &cursor, device, &entry.UniqueIdLength);
        memcpy(data + 8 + i * sizeof(entry), &entry, sizeof(entry));
    }
    *actual = cursor;
    return STATUS_SUCCESS;
}
