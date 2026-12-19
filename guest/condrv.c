/* SPDX-License-Identifier: Apache-2.0 */
#include "device.h"
#include "wincon.h"
#include "winnls.h"

typedef struct { ULONG size; void* data; } ConsoleBuffer;
typedef struct {
    HANDLE client;
    ULONG inputs, outputs;
    ConsoleBuffer buffers[3];
} ConsoleIo;

static BOOL writable(void* data, SIZE_T bytes)
{
    if (!data || bytes > UINTPTR_MAX - (uintptr_t)data) return FALSE;
    for (uintptr_t p = (uintptr_t)data, end = p + bytes; p < end;) {
        wani_vm_region region;
        if (wani_vm_query(p, &region) || region.state != MEM_COMMIT || region.protect & PAGE_GUARD ||
            !(region.protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
            region.base + region.bytes <= p) return FALSE;
        if (region.base + region.bytes >= end) break;
        p = region.base + region.bytes;
    }
    return TRUE;
}

/* Decode CD_USER_DEFINED_IO at the SDK width. Each descriptor points to
 * guest memory. No descriptor or client handle crosses the broker channel. */
static NTSTATUS console_message(const DeviceControl* r, ULONG_PTR* written)
{
    ConsoleIo io = {0};
    if (r->input_bytes < offsetof(ConsoleIo, buffers[2]) || r->input_bytes > sizeof(io))
        return STATUS_INVALID_PARAMETER;
    memcpy(&io, r->input, r->input_bytes);
    if (io.inputs != 1 || !io.outputs || io.outputs > 2 ||
        r->input_bytes != offsetof(ConsoleIo, buffers) + (1 + io.outputs) * sizeof(ConsoleBuffer))
        return STATUS_NOT_SUPPORTED;
    const ConsoleBuffer in = io.buffers[0], out = io.buffers[1];
    if (in.size < 8 || in.size > 128) return STATUS_INVALID_PARAMETER;
    if (!in.data || wani_vm_readable(in.data, in.size)) return STATUS_ACCESS_VIOLATION;
    ULONG header[2];
    memcpy(header, in.data, 8);
    if (header[1] != in.size - 8 || out.size < header[1]) return STATUS_INVALID_PARAMETER;
    if (!writable(out.data, header[1])) return STATUS_ACCESS_VIOLATION;
    BYTE* payload = (BYTE*)in.data + 8;
    ULONG value;
    switch (header[0]) {
    case 0x1000000: { /* GetCP */
        if (header[1] != 8) return STATUS_INVALID_PARAMETER;
        ULONG cp[2] = {payload[4] ? GetConsoleOutputCP() : GetConsoleCP(), !!payload[4]};
        if (!cp[0]) cp[0] = GetOEMCP();
        memcpy(out.data, cp, sizeof(cp));
        break;
    }
    case 0x1000001: /* GetMode */
    case 0x1000002: /* SetMode */
        if (header[1] != 4) return STATUS_INVALID_PARAMETER;
        memcpy(&value, payload, 4);
        if (!(header[0] == 0x1000001 ? GetConsoleMode(io.client, &value) : SetConsoleMode(io.client, value)))
            return STATUS_INVALID_HANDLE;
        memcpy(out.data, &value, 4);
        break;
    case 0x1000008: { /* GetLangId */
        if (header[1] != 2) return STATUS_INVALID_PARAMETER;
        const USHORT lang = 0x0409;
        memcpy(out.data, &lang, 2);
        break;
    }
    case 0x2000007: { /* GetScreenBufferInfo */
        if (header[1] != 92) return STATUS_INVALID_PARAMETER;
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (!GetConsoleScreenBufferInfo(io.client, &info)) return STATUS_INVALID_HANDLE;
        const SHORT fields[] = {info.dwSize.X, info.dwSize.Y, info.dwCursorPosition.X, info.dwCursorPosition.Y,
            info.srWindow.Left, info.srWindow.Top, info.wAttributes, info.srWindow.Right - info.srWindow.Left + 1,
            info.srWindow.Bottom - info.srWindow.Top + 1, info.dwMaximumWindowSize.X, info.dwMaximumWindowSize.Y};
        memset(out.data, 0, 92);
        memcpy(out.data, fields, sizeof(fields));
        break;
    }
    case 0x2000014: { /* GetTitle */
        if (header[1] != 8 || io.outputs != 2) return STATUS_INVALID_PARAMETER;
        const ConsoleBuffer text = io.buffers[2];
        WCHAR name[512];
        DWORD units = GetModuleFileNameW(NULL, name, ARRAYSIZE(name));
        if (!units || units >= ARRAYSIZE(name)) return STATUS_NAME_TOO_LONG;
        char narrow[2048];
        DWORD bytes = payload[4] ? units * 2 : WideCharToMultiByte(CP_ACP, 0, name, units,
            narrow, sizeof(narrow), NULL, NULL);
        if (text.size < bytes) return STATUS_BUFFER_TOO_SMALL;
        if (!writable(text.data, bytes)) return STATUS_ACCESS_VIOLATION;
        memcpy(text.data, payload[4] ? (void*)name : (void*)narrow, bytes);
        const ULONG desc[] = {bytes, !!payload[4] | ((ULONG)!!payload[5] << 8)};
        memcpy(out.data, desc, 8);
        *written = bytes;
        break;
    }
    default: return STATUS_NOT_SUPPORTED;
    }
    return STATUS_SUCCESS;
}

NTSTATUS wani_console_control(const DeviceControl* r, void* out, ULONG size, ULONG_PTR* written)
{
    if (r->code == 0x500023) {
        if (r->input_bytes) return STATUS_INVALID_PARAMETER;
        if (size < sizeof(ULONG_PTR)) return STATUS_BUFFER_TOO_SMALL;
        /* Reserved identity of the virtual console service. */
        const ULONG_PTR server = 4;
        memcpy(out, &server, sizeof(server));
        return STATUS_SUCCESS;
    }
    if (r->code != 0x500016) return STATUS_INVALID_DEVICE_REQUEST;
    const DWORD saved = GetLastError();
    const NTSTATUS status = console_message(r, written);
    SetLastError(saved);
    return status;
}
