/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"
#include "wine/condrv.h"
#include "wincon.h"
#include "winnls.h"

typedef struct { ULONG size; void* data; } ConsoleBuffer;
typedef struct {
    HANDLE client;
    ULONG inputs, outputs;
    ConsoleBuffer buffers[3];
} ConsoleIo;

ULONG wani_console_access(void)
{
    uint32_t access = 0;
    wani_startup_block block;
    if (wani_startup_read(WANI_STARTUP_CONSOLE, (char*)&access, sizeof(access), &block)) return 0;
    return access;
}

static NTSTATUS console_identity(const void* unused, uint32_t* id)
{
    (void)unused;
    *id = wani_nt_next_local_handle;
    return STATUS_SUCCESS;
}

void wani_console_initialize(void)
{
    const ULONG granted = wani_console_access();
    if (!granted) return;
    const ACCESS_MASK access = SYNCHRONIZE | (granted & WANI_CONSOLE_READ ? FILE_GENERIC_READ : 0) |
        (granted & WANI_CONSOLE_WRITE ? FILE_GENERIC_WRITE : 0);
    HANDLE handle;
    const NTSTATUS status = wani_create_object(WANI_OBJECT_DEVICE, DevConsole, access, 0,
        console_identity, NULL, NULL, &handle);
    if (status) __builtin_trap();
    wani_nt_process_parameters.ConsoleHandle = handle;
}

NTSTATUS wani_console_title_io(HANDLE handle, ULONG mode, void* buffer, ULONG bytes, wani_console_title_result* result)
{
    uint32_t id, subtype;
    const ACCESS_MASK access = (mode & ~WANI_CONSOLE_TITLE_ANSI) == WANI_CONSOLE_TITLE_SET ? FILE_WRITE_DATA : FILE_READ_DATA;
    const NTSTATUS status = wani_object_info(handle, WANI_OBJECT_DEVICE, access, &id, NULL, &subtype);
    if (status) return status;
    if ((subtype & ~DevAsync) != DevConsole) return STATUS_INVALID_HANDLE;
    return (NTSTATUS)wani_console_title(mode, buffer, bytes, result);
}

DWORD WINAPI wani_get_console_title(void* title, DWORD capacity, ULONG mode)
{
    const DWORD saved_error = GetLastError();
    const BOOL ansi = (mode & WANI_CONSOLE_TITLE_ANSI) != 0;
    if (capacity && !title) { SetLastError(ERROR_NOACCESS); return 0; }
    if (capacity > WANI_CONSOLE_TITLE_MAX_BYTES / (ansi ? 1 : 2))
        capacity = WANI_CONSOLE_TITLE_MAX_BYTES / (ansi ? 1 : 2);
    wani_console_title_result result;
    const NTSTATUS status = wani_console_title_io(NtCurrentTeb()->Peb->ProcessParameters->ConsoleHandle,
        mode, title, capacity * (ansi ? 1 : 2), &result);
    if (!set_ntstatus(status)) return 0;
    SetLastError(saved_error);
    return result.length;
}

BOOL WINAPI wani_set_console_title(const void* title, BOOL ansi)
{
    if (!title) { SetLastError(ERROR_NOACCESS); return FALSE; }
    ULONG units = 0;
    const ULONG maximum = WANI_CONSOLE_TITLE_MAX_BYTES / (ansi ? 1 : 2);
    while (units <= maximum && (ansi ? ((const char*)title)[units] : ((const WCHAR*)title)[units])) ++units;
    if (units > maximum) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    wani_console_title_result result;
    const NTSTATUS status = wani_console_title_io(NtCurrentTeb()->Peb->ProcessParameters->ConsoleHandle,
        WANI_CONSOLE_TITLE_SET | (ansi ? WANI_CONSOLE_TITLE_ANSI : 0), (void*)title, units * (ansi ? 1 : 2), &result);
    return set_ntstatus(status);
}

DWORD WINAPI GetConsoleTitleW(WCHAR* title, DWORD size) { return wani_get_console_title(title, size, WANI_CONSOLE_TITLE_CURRENT); }
DWORD WINAPI GetConsoleTitleA(char* title, DWORD size) { return wani_get_console_title(title, size, WANI_CONSOLE_TITLE_CURRENT | WANI_CONSOLE_TITLE_ANSI); }
DWORD WINAPI GetConsoleOriginalTitleW(WCHAR* title, DWORD size) { return wani_get_console_title(title, size, WANI_CONSOLE_TITLE_ORIGINAL); }
DWORD WINAPI GetConsoleOriginalTitleA(char* title, DWORD size) { return wani_get_console_title(title, size, WANI_CONSOLE_TITLE_ORIGINAL | WANI_CONSOLE_TITLE_ANSI); }
BOOL WINAPI SetConsoleTitleW(const WCHAR* title) { return wani_set_console_title(title, FALSE); }
BOOL WINAPI SetConsoleTitleA(const char* title) { return wani_set_console_title(title, TRUE); }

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
    if (!((io.inputs == 1 && io.outputs >= 1 && io.outputs <= 2) || (io.inputs == 2 && io.outputs == 1)) ||
        r->input_bytes != offsetof(ConsoleIo, buffers) + (io.inputs + io.outputs) * sizeof(ConsoleBuffer))
        return STATUS_NOT_SUPPORTED;
    const ConsoleBuffer in = io.buffers[0], out = io.buffers[io.inputs];
    if (in.size < 8 || in.size > 128) return STATUS_INVALID_PARAMETER;
    if (!in.data || wani_vm_readable(in.data, in.size)) return STATUS_ACCESS_VIOLATION;
    ULONG header[2];
    memcpy(header, in.data, 8);
    const ACCESS_MASK required = header[0] == 0x2000015 || header[0] == 0x1000002 ? FILE_WRITE_DATA : FILE_READ_DATA;
    if ((r->access & required) != required) return STATUS_ACCESS_DENIED;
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
        if (header[1] != 8 || io.inputs != 1 || io.outputs != 2) return STATUS_INVALID_PARAMETER;
        const ConsoleBuffer text = io.buffers[2];
        if (text.size && !writable(text.data, text.size)) return STATUS_ACCESS_VIOLATION;
        const ULONG mode = (payload[5] ? WANI_CONSOLE_TITLE_ORIGINAL : WANI_CONSOLE_TITLE_CURRENT) |
            (payload[4] ? 0 : WANI_CONSOLE_TITLE_ANSI);
        wani_console_title_result result;
        const NTSTATUS status = (NTSTATUS)wani_console_title(mode, text.data, text.size, &result);
        if (status) return status;
        const ULONG bytes = result.length * (payload[4] ? 2 : 1);
        const ULONG desc[] = {bytes, !!payload[4] | ((ULONG)!!payload[5] << 8)};
        memcpy(out.data, desc, 8);
        *written = bytes;
        break;
    }
    case 0x2000015: {
        if (header[1] != 1 || io.inputs != 2 || io.outputs != 1) return STATUS_INVALID_PARAMETER;
        const ConsoleBuffer text = io.buffers[1];
        if (text.size && (!text.data || wani_vm_readable(text.data, text.size))) return STATUS_ACCESS_VIOLATION;
        wani_console_title_result result;
        const NTSTATUS status = (NTSTATUS)wani_console_title(WANI_CONSOLE_TITLE_SET |
            (payload[0] ? 0 : WANI_CONSOLE_TITLE_ANSI), text.data, text.size, &result);
        if (!status) memcpy(out.data, payload, 1);
        return status;
    }
    default: return STATUS_NOT_SUPPORTED;
    }
    return STATUS_SUCCESS;
}

NTSTATUS wani_console_control(const DeviceControl* r, void* out, ULONG size, ULONG_PTR* written)
{
    if (!wani_console_access()) return STATUS_INVALID_HANDLE;
    if (r->code == IOCTL_CONDRV_GET_TITLE) {
        if (r->input_bytes != sizeof(BOOL) || size < sizeof(struct condrv_title_params) ||
            size > WANI_CONSOLE_TITLE_MAX_BYTES) return STATUS_INVALID_PARAMETER;
        BOOL current;
        memcpy(&current, r->input, sizeof(current));
        const ULONG capacity = (size - sizeof(struct condrv_title_params)) & ~1u;
        WCHAR* text = RtlAllocateHeap(GetProcessHeap(), 0, capacity + sizeof(WCHAR));
        if (!text) return STATUS_NO_MEMORY;
        wani_console_title_result result;
        const NTSTATUS status = (NTSTATUS)wani_console_title(current ? WANI_CONSOLE_TITLE_CURRENT : WANI_CONSOLE_TITLE_ORIGINAL,
            text, capacity + sizeof(WCHAR), &result);
        if (!status) {
            struct condrv_title_params* reply = out;
            const ULONG copied = min(result.length * sizeof(WCHAR), capacity);
            memset(out, 0, sizeof(*reply) + copied);
            reply->title_len = result.length;
            if (copied) memcpy(reply->buffer, text, copied);
            *written = sizeof(*reply) + copied;
        }
        RtlFreeHeap(GetProcessHeap(), 0, text);
        return status;
    }
    if (r->code == IOCTL_CONDRV_SET_TITLE) {
        if (size || (r->input_bytes & 1)) return STATUS_INVALID_PARAMETER;
        wani_console_title_result result;
        return (NTSTATUS)wani_console_title(WANI_CONSOLE_TITLE_SET, r->input, r->input_bytes, &result);
    }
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
