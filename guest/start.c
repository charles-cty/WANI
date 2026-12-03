/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include "common/guest_abi.h"
#include "wine-host.h"
#include "winnls.h"

/* Clang's wasm C entry symbols distinguish the two standard main forms. */
extern int __main_argc_argv(int, char**) __attribute__((weak));
extern int __main_void(void) __attribute__((weak));
static char argument_bytes[WANI_MAX_ARGUMENT_BYTES];
static char* argument_values[WANI_MAX_ARGUMENTS + 1];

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

WCHAR* wani_command_line(void)
{
    static WCHAR* command_line;
    if (command_line) return command_line;

    uint32_t count, bytes;
    if (wani_arguments_size(&count, &bytes) || count > WANI_MAX_ARGUMENTS ||
        bytes > WANI_MAX_ARGUMENT_BYTES) __builtin_trap();

    HANDLE heap = GetProcessHeap();
    unsigned char* original = RtlAllocateHeap(heap, 0, bytes);
    if (!original) return NULL;
    /* Quoting doubles at most every input byte and adds at most one unit
     * per argument after using its original NUL for the separator. */
    WCHAR* buffer = RtlAllocateHeap(heap, 0, (2 * bytes + count) * sizeof(WCHAR));
    if (!buffer) {
        RtlFreeHeap(heap, 0, original);
        return NULL;
    }
    if (wani_arguments_get((char*)original, bytes)) __builtin_trap();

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

static void load_environment(void)
{
    uint32_t bytes;
    if (wani_environment_get(NULL, 0, &bytes)) __builtin_trap();
    if (!bytes) return;

    HANDLE heap = GetProcessHeap();
    char* input = RtlAllocateHeap(heap, 0, bytes);
    uint32_t received;
    if (!input || wani_environment_get(input, bytes, &received) || received != bytes) __builtin_trap();

    const int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, bytes, NULL, 0);
    WCHAR* block = units ? RtlAllocateHeap(heap, 0, units * sizeof(WCHAR)) : NULL;
    if (!block || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, bytes, block, units) != units)
        __builtin_trap();
    RtlFreeHeap(heap, 0, input);
    RtlSetCurrentEnvironment(block, NULL);
}

uint32_t wani_main(void)
{
    uint32_t count = 0, size = 0;
    if (wani_arguments_size(&count, &size) || count > WANI_MAX_ARGUMENTS || size > sizeof(argument_bytes))
        __builtin_trap();
    if (wani_arguments_get(argument_bytes, size)) __builtin_trap();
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
    if (__main_argc_argv) return (uint32_t)__main_argc_argv((int)count, argument_values);
    if (__main_void) return (uint32_t)__main_void();
    __builtin_trap();
}
