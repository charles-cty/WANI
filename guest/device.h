/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "wine-host.h"

/* Uppercase drive letters identify volume devices. The high bit of the
 * subtype indicates an overlapped open. Only the SDK interprets this tag. */
enum { DevNull = 1, DevInput, DevOutput, DevConsole, DevKsec, DevMount, DevPipe,
       DevAsync = 0x100 };
typedef struct {
    ULONG device, code;
    void* input;
    ULONG input_bytes;
    ACCESS_MASK access;
} DeviceControl;
ULONG wani_device_name(const UNICODE_STRING*);
ULONG wani_drive_mask(void);
NTSTATUS wani_open_drive_root(ULONG, uint32_t*);
NTSTATUS wani_device_control(const DeviceControl*, uint32_t, void*, ULONG, ULONG_PTR*);
void wani_volume_link(WCHAR drive, WCHAR link[49]);
WCHAR wani_volume_letter(const WCHAR* name, SIZE_T units);
NTSTATUS wani_mount_control(const DeviceControl*, void*, ULONG, ULONG_PTR*);
static inline WCHAR wani_drive_letter(WCHAR c)
{
    if (c >= 'a' && c <= 'z') return c - 'a' + 'A';
    return c >= 'A' && c <= 'Z' ? c : 0;
}
NTSTATUS wani_console_control(const DeviceControl*, void*, ULONG, ULONG_PTR*);
ULONG wani_console_access(void);
NTSTATUS wani_console_title_io(HANDLE, ULONG, void*, ULONG, wani_console_title_result*);
void wani_console_initialize(void);
