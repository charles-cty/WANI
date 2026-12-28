/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include "common/guest_abi.h"
#include "wine-host.h"
#include "winnls.h"
#include "wani-sdk.h"
#include "execution.h"

static char argument_bytes[WANI_MAX_ARGUMENT_BYTES];
static char* argument_values[WANI_MAX_ARGUMENTS + 1];
static uint32_t argument_count;
static BOOL startup_initialized;

HANDLE WINAPI GetCurrentProcess(void)
{
    return NtCurrentProcess();
}

DWORD WINAPI GetCurrentProcessId(void)
{
    return HandleToULong(NtCurrentTeb()->ClientId.UniqueProcess);
}

void WINAPI RtlExitUserProcess(ULONG status)
{
#ifdef WANI_NATIVE_PE
    extern void wani_native_shutdown_process(void);
    wani_native_shutdown_process();
#endif
    wani_process_exit(status);
}

void WINAPI ExitProcess(DWORD code)
{
    RtlExitUserProcess(code);
}

/* The Windows launcher validates UTF-8 before it reaches guest memory. */
static WCHAR* append_utf16(WCHAR* out, const unsigned char** text)
{
    uint32_t point = *(*text)++;
    if (point >= 0x80) {
        unsigned continuation = point < 0xe0 ? 1 : point < 0xf0 ? 2 : 3;
        point &= 0x7fu >> (continuation + 1);
        while (continuation--)
            point = (point << 6) | (*(*text)++ & 0x3f);
    }
    if (point >= 0x10000) {
        point -= 0x10000;
        *out++ = (WCHAR)(0xd800 + (point >> 10));
        point = 0xdc00 + (point & 0x3ff);
    }
    *out++ = (WCHAR)point;
    return out;
}

static WCHAR* append_argument(WCHAR* out, const unsigned char** text)
{
    const unsigned char* input = *text;
    BOOL quoted = !*input;
    for (const unsigned char* scan = input; *scan && !quoted; ++scan)
        quoted = *scan == ' ' || *scan == '\t' || *scan == '"';
    if (quoted) *out++ = '"';
    while (*input) {
        unsigned backslashes = 0;
        while (*input == '\\') {
            ++input;
            ++backslashes;
        }
        /* An odd run escapes a literal quote. Double a run before a closing quote. */
        if (*input == '"') backslashes = backslashes * 2 + 1;
        else if (!*input && quoted) backslashes *= 2;
        for (unsigned index = 0; index < backslashes; ++index) *out++ = '\\';
        if (*input) out = append_utf16(out, &input);
    }
    if (quoted) *out++ = '"';
    *text = input + 1;
    return out;
}

static unsigned char* read_original_arguments(uint32_t* count, uint32_t* bytes)
{
    wani_startup_block block;
    if (wani_startup_read(WANI_STARTUP_ARGUMENTS, NULL, 0, &block) ||
        block.count > WANI_MAX_ARGUMENTS || block.bytes > WANI_MAX_ARGUMENT_BYTES) __builtin_trap();
    *count = block.count;
    *bytes = block.bytes;
    unsigned char* arguments = RtlAllocateHeap(GetProcessHeap(), 0, block.bytes);
    if (arguments && wani_startup_read(WANI_STARTUP_ARGUMENTS, (char*)arguments, block.bytes, &block))
        __builtin_trap();
    return arguments;
}

const WCHAR* wani_process_image_name(void)
{
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    static WCHAR* image_name;
    if (image_name) return image_name;

    uint32_t count, bytes;
    unsigned char* original = read_original_arguments(&count, &bytes);
    if (!original) return NULL;

    const unsigned char* basename = original;
    const unsigned char* end = original;
    for (; *end; ++end)
        if (*end == '\\' || *end == '/') basename = end + 1;

    static const WCHAR prefix[] = L"\\Device\\WaniImage\\";
    HANDLE heap = GetProcessHeap();
    WCHAR* path = RtlAllocateHeap(heap, 0, sizeof(prefix) + (end - basename) * sizeof(WCHAR));
    if (path) {
        memcpy(path, prefix, sizeof(prefix));
        WCHAR* out = path + ARRAYSIZE(prefix) - 1;
        while (basename < end) out = append_utf16(out, &basename);
        *out = 0;
        image_name = path;
    }
    RtlFreeHeap(heap, 0, original);
    return image_name;
}

WCHAR* wani_command_line(void)
{
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    static WCHAR* command_line;
    if (command_line) return command_line;

    uint32_t count, bytes;
    unsigned char* original = read_original_arguments(&count, &bytes);
    if (!original) return NULL;
    HANDLE heap = GetProcessHeap();
    /* Quoting doubles at most every input byte and adds at most one unit
     * per argument after using its original NUL for the separator. */
    WCHAR* buffer = RtlAllocateHeap(heap, 0, (2 * bytes + count) * sizeof(WCHAR));
    if (!buffer) {
        RtlFreeHeap(heap, 0, original);
        return NULL;
    }
    const unsigned char* input = original;
    WCHAR* out = buffer;
    for (uint32_t index = 0; index < count; ++index) {
        if (index) *out++ = ' ';
        out = append_argument(out, &input);
    }
    *out = 0;
    RtlFreeHeap(heap, 0, original);
    command_line = buffer;
    return command_line;
}

LPWSTR WINAPI GetCommandLineW(void)
{
    WCHAR* line = wani_command_line();
    if (!line) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return line;
}

LPSTR WINAPI GetCommandLineA(void)
{
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    static char* command_line;
    if (command_line) return command_line;
    const WCHAR* line = GetCommandLineW();
    if (!line) return NULL;
    uint32_t units = 0;
    while (line[units++]) {}
    /* A Windows ANSI code page uses at most four bytes per UTF-16 unit. */
    const uint32_t capacity = 4 * units;
    HANDLE heap = GetProcessHeap();
    char* buffer = RtlAllocateHeap(heap, 0, capacity);
    if (!buffer) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    uint32_t written = 0;
    while (units) {
        uint32_t chunk = min(units, 8192u);
        if (chunk < units && (line[chunk - 1] & 0xfc00u) == 0xd800u) --chunk;
        const int bytes = WideCharToMultiByte(CP_ACP, 0, line, chunk, buffer + written,
            4 * chunk, NULL, NULL);
        if (!bytes) {
            RtlFreeHeap(heap, 0, buffer);
            return NULL;
        }
        written += bytes;
        line += chunk;
        units -= chunk;
    }
    command_line = buffer;
    return command_line;
}

void WINAPI GetStartupInfoA(STARTUPINFOA* output)
{
    STARTUPINFOW wide = {0};
    GetStartupInfoW(&wide);
    *output = (STARTUPINFOA){
        .cb = sizeof(*output), .dwFlags = wide.dwFlags,
        .dwX = wide.dwX, .dwY = wide.dwY, .dwXSize = wide.dwXSize, .dwYSize = wide.dwYSize,
        .dwXCountChars = wide.dwXCountChars, .dwYCountChars = wide.dwYCountChars,
        .dwFillAttribute = wide.dwFillAttribute, .wShowWindow = wide.wShowWindow,
        .cbReserved2 = wide.cbReserved2, .lpReserved2 = wide.lpReserved2,
        .hStdInput = wide.hStdInput, .hStdOutput = wide.hStdOutput, .hStdError = wide.hStdError
    };
}

static void load_environment(void)
{
    wani_startup_block block_info;
    if (wani_startup_read(WANI_STARTUP_ENVIRONMENT, NULL, 0, &block_info)) __builtin_trap();
    const uint32_t bytes = block_info.bytes;
    if (!bytes) return;

    HANDLE heap = GetProcessHeap();
    char* input = RtlAllocateHeap(heap, 0, bytes);
    if (!input || wani_startup_read(WANI_STARTUP_ENVIRONMENT, input, bytes, &block_info) ||
        block_info.bytes != bytes) __builtin_trap();

    const int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, bytes, NULL, 0);
    WCHAR* block = units ? RtlAllocateHeap(heap, 0, units * sizeof(WCHAR)) : NULL;
    if (!block || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, bytes, block, units) != units)
        __builtin_trap();
    RtlFreeHeap(heap, 0, input);
    RtlSetCurrentEnvironment(block, NULL);
}

uint32_t wani_initialize_guest(void)
{
    if (startup_initialized) return argument_count;
    wani_initialize_process();
    wani_startup_block block;
    if (wani_startup_read(WANI_STARTUP_ARGUMENTS, argument_bytes, sizeof(argument_bytes), &block) ||
        block.count > WANI_MAX_ARGUMENTS || block.bytes > sizeof(argument_bytes)) __builtin_trap();
    const uint32_t count = block.count, size = block.bytes;
    uint32_t offset = 0;
    for (uint32_t index = 0; index < count; ++index) {
        if (offset >= size) __builtin_trap();
        argument_values[index] = argument_bytes + offset;
        while (offset < size && argument_bytes[offset]) ++offset;
        ++offset;
    }
    if (offset != size) __builtin_trap();
    argument_values[count] = 0;
    load_environment();
    argument_count = count;
    wani_runtime_init();
    startup_initialized = TRUE;
    wani_console_ready();
    wani_runtime_ready();
    return count;
}

char** wani_guest_arguments(void) { return argument_values; }

void wani_finish_guest(void)
{
    wani_console_shutdown();
    wani_crt_finish();
}
