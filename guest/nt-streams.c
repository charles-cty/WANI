/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"
#include "wine/condrv.h"

static WaniMutex standard_stream_lock;
static GuestStream standard_input, standard_output = {.slot = 1}, standard_error = {.slot = 2};
uint32_t wani_nt_standard_input_kind;

GuestStream* wani_nt_standard_by_slot(int slot)
{
    if (slot == 0) return &standard_input;
    if (slot == 1) return &standard_output;
    return slot == 2 ? &standard_error : NULL;
}

static void initialize_standard_streams(void)
{
    wani_mutex_lock(&standard_stream_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* lock = &standard_stream_lock;
    static BOOL initialized;
    if (initialized) return;
    for (int slot = 0; slot < 3; ++slot) {
        uint32_t kind;
        const BOOL closed = wani_io_query(wani_inherited_handle(slot), WANI_QUERY_OBJECT, WANI_OBJECT_KIND, &kind) != 0;
        GuestStream* stream = wani_nt_standard_by_slot(slot);
        __atomic_store_n(&stream->closed, closed, __ATOMIC_RELEASE);
        if (!slot && !closed) wani_nt_standard_input_kind = kind;
    }
    initialized = TRUE;
}

static HANDLE* standard_handle_slot(DWORD kind)
{
    initialize_standard_streams();
    switch (kind) {
    case STD_INPUT_HANDLE:
        return &wani_nt_process_parameters.hStdInput;
    case STD_OUTPUT_HANDLE: return &wani_nt_process_parameters.hStdOutput;
    case STD_ERROR_HANDLE: return &wani_nt_process_parameters.hStdError;
    default: return NULL;
    }
}

static GuestStream* standard_stream(HANDLE handle)
{
    initialize_standard_streams();
    if (handle == WANI_STDIN_HANDLE) {
        return &standard_input;
    }
    if (handle == WANI_STDOUT_HANDLE) return &standard_output;
    if (handle == WANI_STDERR_HANDLE) return &standard_error;
    return NULL;
}

GuestStream* wani_nt_find_stream(HANDLE handle)
{
    GuestStream* stream = standard_stream(handle);
    if (!stream) { const unsigned slot = wani_nt_find_handle(handle); if (slot < ARRAYSIZE(wani_nt_handles)) stream = wani_nt_handles[slot].stream; }
    return stream && !__atomic_load_n(&stream->closed, __ATOMIC_ACQUIRE) ? stream : NULL;
}

uint32_t wani_nt_stream_id(HANDLE handle)
{
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[slot].stream) return wani_nt_handles[slot].id;
    const GuestStream* stream = wani_nt_find_stream(handle);
    return stream ? wani_inherited_handle(stream->slot) : 0;
}
int wani_nt_stream_slot(HANDLE handle)
{
    const GuestStream* stream = wani_nt_find_stream(handle);
    return stream ? (int)stream->slot : -1;
}
static uint32_t output_stream(HANDLE handle)
{
    return wani_nt_stream_slot(handle) > 0 ? wani_nt_stream_id(handle) : 0;
}

BOOL WINAPI GetConsoleMode(HANDLE handle, DWORD* mode)
{
    const uint32_t stream = output_stream(handle);
    if (!stream && (wani_nt_stream_slot(handle) != 0))
        return set_ntstatus(STATUS_INVALID_HANDLE);
    if (!mode) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    uint32_t result;
    if (!set_ntstatus((NTSTATUS)wani_terminal_query(stream ? stream : wani_nt_stream_id(handle), WANI_TERMINAL_MODE, &result))) return FALSE;
    *mode = result;
    return TRUE;
}

BOOL WINAPI SetConsoleMode(HANDLE handle, DWORD mode)
{
    if (wani_nt_stream_slot(handle) < 0) return set_ntstatus(STATUS_INVALID_HANDLE);
    return set_ntstatus((NTSTATUS)wani_terminal_set_mode(wani_nt_stream_id(handle), mode));
}

UINT WINAPI GetConsoleCP(void)
{
    if (!wani_nt_find_stream(WANI_STDIN_HANDLE)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    uint32_t code_page;
    return set_ntstatus((NTSTATUS)wani_terminal_query(wani_inherited_handle(0), WANI_TERMINAL_CODE_PAGE, &code_page)) ? code_page : 0;
}

UINT WINAPI GetConsoleOutputCP(void)
{
    uint32_t code_page;
    NTSTATUS status = STATUS_INVALID_HANDLE;
    if (wani_nt_find_stream(WANI_STDOUT_HANDLE)) status = (NTSTATUS)wani_terminal_query(wani_inherited_handle(1), WANI_TERMINAL_CODE_PAGE, &code_page);
    if (status && wani_nt_find_stream(WANI_STDERR_HANDLE)) status = (NTSTATUS)wani_terminal_query(wani_inherited_handle(2), WANI_TERMINAL_CODE_PAGE, &code_page);
    return set_ntstatus(status) ? code_page : 0;
}

static BOOL query_console_output(HANDLE handle, uint32_t kind, void* result)
{
    const uint32_t stream = output_stream(handle);
    if (!stream) return set_ntstatus(STATUS_INVALID_HANDLE);
    return set_ntstatus((NTSTATUS)wani_terminal_query(stream ? stream : wani_nt_stream_id(handle), kind, result));
}

BOOL WINAPI GetConsoleScreenBufferInfo(HANDLE handle, CONSOLE_SCREEN_BUFFER_INFO* info)
{
    if (!info) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    wani_terminal_screen screen;
    if (!query_console_output(handle, WANI_TERMINAL_SCREEN, &screen)) return FALSE;
    *info = (CONSOLE_SCREEN_BUFFER_INFO){
        {screen.buffer.columns, screen.buffer.rows}, {screen.cursor.columns, screen.cursor.rows},
        screen.attributes, {screen.left, screen.top, screen.right, screen.bottom},
        {screen.max_window.columns, screen.max_window.rows}
    };
    return TRUE;
}

BOOL WINAPI SetConsoleTextAttribute(HANDLE handle, WORD attributes)
{
    const uint32_t stream = output_stream(handle);
    if (!stream) return set_ntstatus(STATUS_INVALID_HANDLE);
    return set_ntstatus(wani_terminal_set_attributes(stream, attributes));
}

static BOOL write_console(HANDLE handle, const void* buffer, DWORD length, DWORD* written,
    const void* reserved, uint32_t encoding, uint32_t unit_bytes)
{
    const uint32_t stream = output_stream(handle);
    if (!stream) return set_ntstatus(STATUS_INVALID_HANDLE);
    if (reserved || length > WANI_MAX_TRANSFER_BYTES / unit_bytes) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (!buffer && length) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    uint32_t transferred;
    if (!set_ntstatus((NTSTATUS)wani_terminal_write(stream, encoding, buffer, length * unit_bytes, &transferred)))
        return FALSE;
    if (written) *written = transferred / unit_bytes;
    return TRUE;
}

BOOL WINAPI WriteConsoleA(HANDLE handle, const void* buffer, DWORD length, DWORD* written, void* reserved)
{
    return write_console(handle, buffer, length, written, reserved, WANI_TERMINAL_ANSI, 1);
}

BOOL WINAPI WriteConsoleW(HANDLE handle, const void* buffer, DWORD length, DWORD* written, void* reserved)
{
    return write_console(handle, buffer, length, written, reserved, WANI_TERMINAL_UTF16, sizeof(WCHAR));
}

static BOOL read_console(HANDLE handle, void* buffer, DWORD capacity, DWORD* read,
    const void* control, uint32_t encoding, uint32_t unit_bytes)
{
    if (wani_nt_stream_slot(handle) != 0) return set_ntstatus(STATUS_INVALID_HANDLE);
    if (control || capacity > WANI_MAX_TRANSFER_BYTES / unit_bytes) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if ((!buffer && capacity) || !read) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    wani_mutex_lock(&wani_nt_standard_read_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* input_lock = &wani_nt_standard_read_lock;
    uint32_t transferred;
    if (!set_ntstatus(wani_nt_read_input(wani_nt_stream_id(handle), encoding, buffer, capacity * unit_bytes, &transferred, NULL)))
        return FALSE;
    *read = transferred / unit_bytes;
    return TRUE;
}

BOOL WINAPI ReadConsoleA(HANDLE handle, void* buffer, DWORD capacity, DWORD* read, void* control)
{
    return read_console(handle, buffer, capacity, read, control, WANI_TERMINAL_ANSI, 1);
}

BOOL WINAPI ReadConsoleW(HANDLE handle, void* buffer, DWORD capacity, DWORD* read, void* control)
{
    return read_console(handle, buffer, capacity, read, control, WANI_TERMINAL_UTF16, sizeof(WCHAR));
}

/* Wine uses ConDrv IOCTLs for its public console APIs. Keep the NT boundary
 * on the same terminal services as the static SDK. */
NTSTATUS wani_nt_console_ioctl(HANDLE handle, ULONG code, const void* input, ULONG input_bytes,
    void* output, ULONG output_bytes, ULONG_PTR* actual)
{
    const DWORD saved = GetLastError();
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    DWORD count = 0, value;
    switch (code) {
    case IOCTL_CONDRV_GET_MODE:
        if (input_bytes || output_bytes < sizeof(value)) return STATUS_INVALID_PARAMETER;
        if (!output) return STATUS_ACCESS_VIOLATION;
        if (GetConsoleMode(handle, &value)) { memcpy(output, &value, sizeof(value)); *actual = sizeof(value); status = STATUS_SUCCESS; }
        else status = STATUS_INVALID_HANDLE;
        break;
    case IOCTL_CONDRV_SET_MODE:
        if (input_bytes != sizeof(value) || !input) return STATUS_INVALID_PARAMETER;
        memcpy(&value, input, sizeof(value));
        status = SetConsoleMode(handle, value) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
        break;
    case IOCTL_CONDRV_READ_CONSOLE:
    case IOCTL_CONDRV_READ_FILE:
        if (input_bytes || (code == IOCTL_CONDRV_READ_CONSOLE && (output_bytes & 1))) return STATUS_INVALID_PARAMETER;
        if (!(code == IOCTL_CONDRV_READ_CONSOLE ?
            ReadConsoleW(handle, output, output_bytes / sizeof(WCHAR), &count, NULL) :
            ReadConsoleA(handle, output, output_bytes, &count, NULL))) status = STATUS_INVALID_HANDLE;
        else { *actual = count * (code == IOCTL_CONDRV_READ_CONSOLE ? sizeof(WCHAR) : 1); status = STATUS_SUCCESS; }
        break;
    case IOCTL_CONDRV_WRITE_CONSOLE:
    case IOCTL_CONDRV_WRITE_FILE:
        if (code == IOCTL_CONDRV_WRITE_CONSOLE && (input_bytes & 1)) return STATUS_INVALID_PARAMETER;
        if (!(code == IOCTL_CONDRV_WRITE_CONSOLE ?
            WriteConsoleW(handle, input, input_bytes / sizeof(WCHAR), &count, NULL) :
            WriteConsoleA(handle, input, input_bytes, &count, NULL))) status = STATUS_INVALID_HANDLE;
        else { *actual = count * (code == IOCTL_CONDRV_WRITE_CONSOLE ? sizeof(WCHAR) : 1); status = STATUS_SUCCESS; }
        break;
    }
    SetLastError(saved);
    return status;
}

_Static_assert(sizeof(INPUT_RECORD) == WANI_TERMINAL_RECORD_BYTES, "Console record ABI");

BOOL WINAPI ReadConsoleInputA(HANDLE handle, INPUT_RECORD* buffer, DWORD capacity, DWORD* read)
{
    return read_console(handle, buffer, capacity, read, NULL, WANI_TERMINAL_RECORDS_ANSI, sizeof(*buffer));
}

BOOL WINAPI ReadConsoleInputW(HANDLE handle, INPUT_RECORD* buffer, DWORD capacity, DWORD* read)
{
    return read_console(handle, buffer, capacity, read, NULL, WANI_TERMINAL_RECORDS_UTF16, sizeof(*buffer));
}

HANDLE WINAPI GetStdHandle(DWORD kind)
{
    const HANDLE* slot = standard_handle_slot(kind);
    if (!slot) {
        SetLastError(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    const HANDLE handle = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    const GuestStream* stream = standard_stream(handle);
    return stream && !wani_nt_find_stream(handle) ? NULL : handle;
}

BOOL WINAPI SetStdHandleEx(DWORD kind, HANDLE handle, HANDLE* previous)
{
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    HANDLE* slot = standard_handle_slot(kind);
    if (!slot) {
        if (previous) *previous = NULL;
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const HANDLE old = __atomic_exchange_n(slot, handle, __ATOMIC_ACQ_REL);
    if (previous) *previous = old;
    return TRUE;
}

BOOL WINAPI SetStdHandle(DWORD kind, HANDLE handle) { return SetStdHandleEx(kind, handle, NULL); }

void wani_initialize_process(void)
{
    initialize_standard_streams();
    wani_nt_process_parameters.hStdInput = standard_input.closed ? NULL : WANI_STDIN_HANDLE;
    wani_nt_process_parameters.hStdOutput = standard_output.closed ? NULL : WANI_STDOUT_HANDLE;
    wani_nt_process_parameters.hStdError = standard_error.closed ? NULL : WANI_STDERR_HANDLE;
    wani_nt_initialize_inherited_handles();
    wani_console_initialize();
}
