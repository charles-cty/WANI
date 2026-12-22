/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <wincon.h>
#include <wani-pe.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <corecrt_startup.h>
#include <wchar.h>
#include <fcntl.h>
#include <io.h>
#include <errno.h>
#include <math.h>
#include <new.h>
#include <sys/stat.h>
#include "win32-check.h"

static uint32_t invoke(unsigned bits, const char* library, const char* name,
    const uint64_t* arguments, unsigned count, uint64_t* result)
{
    wani_pe_context context = {.address_bits = bits};
    const uint32_t id = wani_pe_find_export(library, name, bits);
    if (id == UINT32_MAX) return 99;
    return wani_pe_invoke(&context, id, arguments, count, result);
}

typedef struct InvalidContext {
    wani_pe_context context;
    struct InvalidContext* nested;
    unsigned calls;
    unsigned failed;
    uint32_t status;
} InvalidContext;

static uint32_t invalid_parameter(void* opaque, const uint64_t* arguments)
{
    InvalidContext* state = opaque;
    ++state->calls;
    int error = 0;
    if (_get_errno(&error) || error != EBADF) state->failed = 1;
    for (unsigned i = 0; i < 5; ++i)
        if (arguments[i]) state->failed = 1;
    if (state->nested) {
        wani_pe_context* previous = wani_pe_select_context(&state->nested->context);
        char byte = 'Z';
        if (previous != &state->context || _read(-1, &byte, 1) != -1 || byte != 'Z')
            state->failed = 1;
        if (wani_pe_select_context(previous) != &state->nested->context) state->failed = 1;
    }
    return state->status;
}

static int crt_invalid_context(void)
{
    InvalidContext inner = {.context = {.invalid_parameter = invalid_parameter}, .status = 2};
    InvalidContext outer = {.context = {.invalid_parameter = invalid_parameter}, .nested = &inner};
    inner.context.context = &inner;
    outer.context.context = &outer;
    CHECK(!wani_pe_select_context(&outer.context));
    char byte = 'Z';
    CHECK(_read(-1, &byte, 1) == -1 && byte == 'Z');
    CHECK(!outer.failed && !inner.failed && outer.calls == 1 && inner.calls == 1);
    CHECK(!outer.context.callback_status && inner.context.callback_status == 2);
    CHECK(_read(1, &byte, 0) == 0 && outer.calls == 1);
    outer.nested = NULL;
    CHECK(_read(-1, &byte, 0) == -1 && outer.calls == 2);
    const int closed = _dup(1);
    CHECK(closed >= 0 && !_close(closed));
    CHECK(_read(closed, &byte, 1) == -1 && outer.calls == 3);
    outer.status = 3;
    CHECK(_read(-1, &byte, 1) == -1 && outer.calls == 4 && outer.context.callback_status == 3);
    CHECK(_read(-1, &byte, 1) == -1 && outer.calls == 4);
    CHECK(wani_pe_select_context(NULL) == &outer.context);
    CHECK(!wani_pe_select_context(NULL));
    CHECK(_read(-1, &byte, 0) == 0);
    return 0;
}

typedef struct {
    wani_pe_context context;
    unsigned calls;
    unsigned nested;
    unsigned failed;
} Progress;

static uint32_t progress(void* opaque, uint64_t address, const uint64_t* arguments,
    const uint8_t* widths, uint32_t count, uint64_t* result)
{
    Progress* state = opaque;
    const uint8_t expected[] = {8, 8, 8, 8, 4, 4, 0, 0, 0};
    ++state->calls;
    if (address != 0x1234 || count != ARRAYSIZE(expected) || memcmp(widths, expected, sizeof(expected)) ||
        arguments[0] != 3 || arguments[1] > 3 || arguments[2] != 3 || arguments[3] > 3 ||
        arguments[4] != 1 || arguments[5] > 1 || arguments[8] != 0x13579bdf) state->failed = 1;
    const HANDLE source = (HANDLE)(uintptr_t)wani_pe_decode_handle(state->context.address_bits, arguments[6]);
    const HANDLE target = (HANDLE)(uintptr_t)wani_pe_decode_handle(state->context.address_bits, arguments[7]);
    if (GetFileType(source) != FILE_TYPE_DISK || GetFileType(target) != FILE_TYPE_DISK) state->failed = 1;
    if (!state->nested) {
        state->nested = 1;
        const uint64_t nested[] = {(uintptr_t)L"output\\auto.bin", (uintptr_t)L"output\\auto-nested.bin", 0x1234, 0x13579bdf, 0, 0};
        uint64_t copied;
        const uint32_t id = wani_pe_find_export("kernel32.dll", "CopyFileExW", state->context.address_bits);
        if (wani_pe_invoke(&state->context, id, nested, ARRAYSIZE(nested), &copied) || !copied) state->failed = 1;
    }
    *result = PROGRESS_CONTINUE;
    return 0;
}

static BOOL copied_bytes(const WCHAR* name)
{
    HANDLE file = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    unsigned char bytes[4];
    DWORD read = 0;
    const BOOL success = ReadFile(file, bytes, sizeof(bytes), &read, NULL);
    CloseHandle(file);
    return success && read == 3 && bytes[0] == 0x41 && bytes[1] == 0x80 && bytes[2] == 0x13;
}

static int crt_aliases(unsigned bits)
{
    uint64_t result;
    uint64_t application_commode, system_commode;
    CHECK(!invoke(bits, "ucrtbase.dll", "__p__commode", NULL, 0, &application_commode));
    CHECK(!invoke(bits, "ucrtbase.dll", "_o___p__commode", NULL, 0, &system_commode));
    CHECK(application_commode == system_commode && application_commode == (uintptr_t)__p__commode());
    unsigned int* commit_mode = (unsigned int*)(uintptr_t)application_commode;
    const unsigned int previous_commit_mode = *commit_mode;
    *commit_mode = 0x4000;
    CHECK(*__p__commode() == 0x4000);
    *commit_mode = 0x418013ff;
    CHECK(!invoke(bits, "ucrtbase.dll", "_o___p__commode", NULL, 0, &result) &&
        *(unsigned int*)(uintptr_t)result == 0x418013ff);
    *commit_mode = previous_commit_mode;
    uint64_t application_errno, system_errno;
    CHECK(!invoke(bits, "ucrtbase.dll", "_errno", NULL, 0, &application_errno));
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__errno", NULL, 0, &system_errno));
    CHECK(application_errno != system_errno);
    int* app_error = (int*)(uintptr_t)application_errno;
    int* os_error = (int*)(uintptr_t)system_errno;
    const int old_app_error = *app_error, old_os_error = *os_error;
    const uint64_t app_value[] = {81}, os_value[] = {93};
    CHECK(!invoke(bits, "ucrtbase.dll", "_set_errno", app_value, 1, &result));
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__set_errno", os_value, 1, &result));
    CHECK(*app_error == 81 && *os_error == 93);
    *app_error = old_app_error;
    *os_error = old_os_error;
    extern int MSVCRT_app_type;
    const int previous_app_type = MSVCRT_app_type;
    const int previous_new_mode = _query_new_mode();
    const int app_types[] = {0, 1, 2, -1, 0x418013ff};
    CHECK(wani_pe_find_export("ucrtbase.dll", "_o__set_app_type", bits) !=
        wani_pe_find_export("ucrtbase.dll", "_set_app_type", bits));
    for (unsigned i = 0; i < ARRAYSIZE(app_types); ++i) {
        const uint64_t type[] = {(uint32_t)app_types[i]};
        CHECK(!invoke(bits, "ucrtbase.dll", "_o__set_app_type", type, 1, &result));
        CHECK(MSVCRT_app_type == app_types[i]);
    }
    const uint64_t restore_type[] = {(uint32_t)previous_app_type};
    CHECK(!invoke(bits, "msvcrt.dll", "__set_app_type", restore_type, 1, &result));
    CHECK(MSVCRT_app_type == previous_app_type);
    const uint64_t enabled[] = {1}, disabled[] = {0};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__set_new_mode", disabled, 1, &result));
    const uint32_t previous_system_mode = (uint32_t)result;
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__set_new_mode", enabled, 1, &result) && result == 0);
    CHECK(!invoke(bits, "ucrtbase.dll", "_query_new_mode", NULL, 0, &result) && result == (uint32_t)previous_new_mode);
    CHECK(!invoke(bits, "ucrtbase.dll", "_set_new_mode", enabled, 1, &result) && result == (uint32_t)previous_new_mode);
    CHECK(!invoke(bits, "ucrtbase.dll", "_query_new_mode", NULL, 0, &result) && result == 1);
    CHECK(!invoke(bits, "ucrtbase.dll", "_set_new_mode", disabled, 1, &result) && result == 1);
    CHECK(!invoke(bits, "ucrtbase.dll", "_query_new_mode", NULL, 0, &result) && !result);
    CHECK(_set_new_mode(previous_new_mode) == 0);
    const uint64_t restore_system_mode[] = {previous_system_mode};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__set_new_mode", restore_system_mode, 1, &result) && result == 1);
    uint32_t clock32[] = {0x418013ff, 0, 0xff138041};
    const uint64_t clock[] = {(uintptr_t)&clock32[1]};
    CHECK(!invoke(bits, "ucrtbase.dll", "_time32", clock, 1, &result));
    CHECK(result == clock32[1] && result > 0 && result < INT32_MAX);
    CHECK(clock32[0] == 0x418013ff && clock32[2] == 0xff138041);
    const uint64_t open[] = {(uintptr_t)L"output\\auto-crt-handle.bin", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0};
    CHECK(!invoke(bits, "kernel32.dll", "CreateFileW", open, 7, &result) && result != UINT64_MAX);
    const uint64_t handle = result;
    const uint64_t wrap[] = {handle, _O_RDWR | _O_BINARY};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__open_osfhandle", wrap, 2, &result) && result != UINT32_MAX);
    const uint64_t descriptor[] = {result};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__get_osfhandle", descriptor, 1, &result) && result == handle);
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__close", descriptor, 1, &result) && !result);
    const uint64_t closed[] = {handle};
    SetLastError(0);
    CHECK(!invoke(bits, "kernel32.dll", "GetFileType", closed, 1, &result) &&
        result == FILE_TYPE_UNKNOWN && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(wani_pe_find_export("ucrtbase.dll", "_o__creat", bits) !=
        wani_pe_find_export("ucrtbase.dll", "_creat", bits));
    const uint64_t create[] = {(uintptr_t)"output\\auto-crt.bin", _S_IREAD | _S_IWRITE};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__creat", create, 2, &result) && result != UINT32_MAX);
    const uint64_t file = result;
    const uint64_t binary[] = {file, _O_BINARY};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__setmode", binary, 2, &result) && result != UINT32_MAX);
    const unsigned char bytes[] = {0x41, 0x80, 0x13};
    const uint64_t write[] = {file, (uintptr_t)bytes, sizeof(bytes)};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__write", write, 3, &result) && result == sizeof(bytes));
    const uint64_t duplicate[] = {file};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__dup", duplicate, 1, &result) && result != UINT32_MAX);
    const uint64_t other = result;
    const uint64_t original[] = {file};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__close", original, 1, &result) && !result);
    const uint64_t tell[] = {other};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__tell", tell, 1, &result) && result == 3);
    const uint64_t seek[] = {other, 1, SEEK_SET};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__lseek", seek, 3, &result) && result == 1);
    unsigned char tail[4] = {0x93, 0x93, 0x93, 0x93};
    const uint64_t read[] = {other, (uintptr_t)(tail + 1), 2};
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__read", read, 3, &result) && result == 2);
    CHECK(tail[0] == 0x93 && tail[1] == 0x80 && tail[2] == 0x13 && tail[3] == 0x93);
    CHECK(!invoke(bits, "ucrtbase.dll", "_o__close", tell, 1, &result) && !result);
    CHECK(copied_bytes(L"output\\auto-crt.bin"));
    /* Function-pointer tables require guest callbacks, even with visible declarations. */
    CHECK(wani_pe_find_export("ucrtbase.dll", "_initterm", bits) != UINT32_MAX);
    const uint64_t empty_initializers[] = {0, 0};
    CHECK(invoke(bits, "ucrtbase.dll", "_initterm", empty_initializers, 2, &result) == 1);
    return 0;
}

/* Call the Wine CRT implementation directly to exercise its domain error path. */
extern double __cdecl MSVCRT_sqrt(double);

static uint32_t math_error_callback(void* opaque, struct _exception* error, int* handled)
{
    unsigned* calls = opaque;
    ++*calls;
    if (error->type != 1 || strcmp(error->name, "sqrt") || error->arg1 != -4.5 ||
        error->arg2 != 0 || error->retval == error->retval) return 1;
    if (*calls == 2) {
        *handled = 0;
        return 0;
    }
    error->retval = 3.75;
    *handled = 1;
    return *calls == 1 ? 0 : 7;
}

static int check_width(unsigned bits)
{
    const uint64_t mask = bits == 32 ? UINT32_MAX : UINT64_MAX;
    const uint64_t samples[] = {0, 1, 0x80000000, UINT32_MAX, 0x1234567887654321, UINT64_MAX};
    for (unsigned i = 0; i < ARRAYSIZE(samples); ++i) {
        const uint64_t original = samples[i] & mask;
        uint64_t encoded, decoded;
        CHECK(!invoke(bits, "kernel32.dll", "EncodePointer", &original, 1, &encoded));
        CHECK(!(encoded & ~mask) && (original || encoded));
        CHECK(!invoke(bits, "kernel32.dll", "DecodePointer", &encoded, 1, &decoded) && decoded == original);
        CHECK(!invoke(bits, "ntdll.dll", "RtlDecodePointer", &encoded, 1, &decoded) && decoded == original);
    }
    DECLSPEC_ALIGN(16) unsigned char slist[32];
    memset(slist, 0xa5, sizeof(slist));
    const uint64_t list_argument = (uintptr_t)slist;
    uint64_t ignored;
    CHECK(!invoke(bits, "kernel32.dll", "InitializeSListHead", &list_argument, 1, &ignored));
    const unsigned header_bytes = bits == 64 ? 16 : 8;
    for (unsigned i = 0; i < sizeof(slist); ++i)
        CHECK(slist[i] == (i < header_bytes ? (i == 8 ? 1 : 0) : 0xa5));
    const TIME_ZONE_INFORMATION zone = {.Bias = 330};
    const SYSTEMTIME utc = {.wYear = 2024, .wMonth = 1, .wDay = 1, .wHour = 2, .wMinute = 15};
    SYSTEMTIME local;
    const uint64_t calendar[] = {(uintptr_t)&zone, (uintptr_t)&utc, (uintptr_t)&local};
    CHECK(!invoke(bits, "kernel32.dll", "SystemTimeToTzSpecificLocalTime", calendar, 3, &ignored) && ignored);
    CHECK(local.wYear == 2023 && local.wMonth == 12 && local.wDay == 31 && local.wHour == 20 && local.wMinute == 45);
    unsigned calls = 0;
    wani_pe_context context = {.address_bits = bits, .context = &calls, .math_error = math_error_callback};
    CHECK(!wani_pe_select_context(&context));
    CHECK(MSVCRT_sqrt(9) == 3 && !calls);
    CHECK(!_set_errno(0));
    CHECK(MSVCRT_sqrt(-4.5) == 3.75 && calls == 1 && !context.callback_status);
    int error = 0;
    CHECK(!_get_errno(&error) && error == 0);
    const double declined = MSVCRT_sqrt(-4.5);
    CHECK(declined != declined && calls == 2 && !context.callback_status);
    CHECK(!_get_errno(&error) && error == EDOM);
    MSVCRT_sqrt(-4.5);
    MSVCRT_sqrt(-4.5);
    CHECK(calls == 3 && context.callback_status == 7);
    CHECK(wani_pe_select_context(NULL) == &context);
    CHECK(wani_pe_find_export("kernel32.dll", "TlsGetValue", bits) != UINT32_MAX);
    CHECK(wani_pe_find_export("ucrtbase.dll", "__setusermatherr", bits) != UINT32_MAX);
    CHECK(wani_pe_find_export("msvcrt.dll", "__setusermatherr", bits) != UINT32_MAX);
    uint64_t console_handle, console_result;
    const uint64_t standard_output[] = {(uint32_t)STD_OUTPUT_HANDLE};
    CHECK(!invoke(bits, "kernel32.dll", "GetStdHandle", standard_output, 1, &console_handle));
    INPUT_RECORD event = {.EventType = 0x4180};
    DWORD records_read = 99;
    const uint64_t records[] = {console_handle, (uintptr_t)&event, 1, (uintptr_t)&records_read};
    CHECK(!invoke(bits, "kernel32.dll", "ReadConsoleInputA", records, ARRAYSIZE(records), &console_result) &&
        !console_result && GetLastError() == ERROR_INVALID_HANDLE && event.EventType == 0x4180);
    CHECK(!invoke(bits, "kernel32.dll", "ReadConsoleInputW", records, ARRAYSIZE(records), &console_result) &&
        !console_result && GetLastError() == ERROR_INVALID_HANDLE && event.EventType == 0x4180);
    const uint64_t console_mode[] = {console_handle, 0};
    CHECK(!invoke(bits, "kernel32.dll", "SetConsoleMode", console_mode, ARRAYSIZE(console_mode), &console_result) &&
        !console_result && GetLastError() == ERROR_INVALID_HANDLE);
    WCHAR combined[MAX_PATH];
    uint64_t combined_result;
    const uint64_t combine[] = {(uintptr_t)combined, (uintptr_t)L"C:\\base\\child", (uintptr_t)L"..\\leaf"};
    CHECK(wani_pe_find_export("shlwapi.dll", "PathCombineW", bits) ==
        wani_pe_find_export("kernelbase.dll", "PathCombineW", bits));
    CHECK(!invoke(bits, "shlwapi.dll", "PathCombineW", combine, ARRAYSIZE(combine), &combined_result) &&
        combined_result == (uintptr_t)combined && !wcscmp(combined, L"C:\\base\\leaf"));
    CHECK(!crt_aliases(bits));
    uint64_t result;
    const uint64_t comparison[] = {0x0409, NORM_IGNORECASE, (uintptr_t)"Alpha", UINT32_MAX,
        (uintptr_t)"alpha", UINT32_MAX - 1};
    CHECK(!invoke(bits, "kernel32.dll", "CompareStringA", comparison, ARRAYSIZE(comparison), &result) &&
        result == CSTR_EQUAL);
    const uint64_t counted[] = {0x0411, 0, (uintptr_t)"\x82\xa0", 2, (uintptr_t)"\x82\xa2", 2};
    CHECK(!invoke(bits, "kernelbase.dll", "CompareStringA", counted, ARRAYSIZE(counted), &result) &&
        result == CSTR_LESS_THAN);
    const uint64_t identities[] = {1, UINT64_C(0x100000010), UINT64_C(0x200000020), UINT64_MAX, UINT64_MAX - 1};
    for (unsigned i = 0; i < ARRAYSIZE(identities); ++i) {
        uint64_t encoded, repeated;
        CHECK(!wani_pe_encode_handle(bits, identities[i], &encoded));
        CHECK(!wani_pe_encode_handle(bits, identities[i], &repeated) && encoded == repeated);
        CHECK(wani_pe_decode_handle(bits, encoded) == identities[i]);
        CHECK(bits != 32 || encoded <= UINT32_MAX);
    }
    uint64_t encoded[257];
    for (unsigned i = 0; i < ARRAYSIZE(encoded); ++i) {
        /* Force hash collisions and values on both sides of the 4 GiB limit. */
        const uint64_t value = UINT64_C(0xfffff000) + (uint64_t)i * 0x1000;
        CHECK(!wani_pe_encode_handle(bits, value, &encoded[i]));
        CHECK(wani_pe_decode_handle(bits, encoded[i]) == value);
        if (i) CHECK(encoded[i] != encoded[i - 1]);
    }
    for (unsigned i = 0; i < ARRAYSIZE(encoded); ++i) {
        const unsigned index = (i * 13) % ARRAYSIZE(encoded);
        const uint64_t value = UINT64_C(0xfffff000) + (uint64_t)index * 0x1000;
        CHECK(wani_pe_decode_handle(bits, encoded[index]) == value);
    }
    uint32_t security32[] = {12, 0, FALSE};
    SECURITY_ATTRIBUTES security = {sizeof(security), NULL, FALSE};
    const void* attributes = bits == 32 ? (const void*)security32 : &security;
    const uint64_t directory[] = {(uintptr_t)L"output\\auto-directory", (uintptr_t)attributes};
    CHECK(!invoke(bits, "kernel32.dll", "CreateDirectoryW", directory, 2, &result) && result);
    const uint64_t query[] = {(uintptr_t)L"output\\auto-directory"};
    CHECK(!invoke(bits, "kernel32.dll", "GetFileAttributesW", query, 1, &result));
    CHECK(result != INVALID_FILE_ATTRIBUTES && (result & FILE_ATTRIBUTE_DIRECTORY));

    WCHAR path[256];
    _Alignas(8) unsigned char slot[24] = {0};
    const unsigned slot_offset = bits / 8;
    const uint32_t before = 0x418013ff, after = 0xff138041;
    memcpy(slot, &before, 4);
    memcpy(slot + slot_offset + bits / 8, &after, 4);
    const uint64_t full[] = {(uintptr_t)L"output\\auto-directory", ARRAYSIZE(path), (uintptr_t)path, (uintptr_t)(slot + slot_offset)};
    CHECK(!invoke(bits, "kernel32.dll", "GetFullPathNameW", full, 4, &result) && result);
    uint64_t part = 0;
    memcpy(&part, slot + slot_offset, bits / 8);
    CHECK(part && *(WCHAR*)(uintptr_t)part == L'a');
    CHECK(!memcmp(slot, &before, 4) && !memcmp(slot + slot_offset + bits / 8, &after, 4));
    const uint64_t heap_args[] = {0, 0};
    CHECK(!invoke(bits, "kernel32.dll", "GetProcessHeaps", heap_args, 2, &result) && result > 0 && result < 8);
    const uint64_t heaps = result;
    _Alignas(8) unsigned char handles[80];
    memset(handles, 0x93, sizeof(handles));
    const uint64_t list[] = {heaps + 1, (uintptr_t)(handles + slot_offset)};
    CHECK(!invoke(bits, "kernel32.dll", "GetProcessHeaps", list, 2, &result) && result == heaps);
    for (unsigned i = 0; i < 4; ++i) CHECK(handles[i] == 0x93);
    for (unsigned i = slot_offset + (unsigned)heaps * bits / 8; i < sizeof(handles); ++i) CHECK(handles[i] == 0x93);
    uint64_t first_heap = 0;
    memcpy(&first_heap, handles + slot_offset, bits / 8);
    CHECK(!invoke(bits, "kernel32.dll", "GetProcessHeap", NULL, 0, &result) && result == first_heap);
#ifdef _WIN64
    if (bits == 32) {
        uint32_t entry = 0x418013ff;
        const uint64_t loader_entry[] = {0, (uintptr_t)&entry};
        CHECK(invoke(bits, "ntdll.dll", "LdrFindEntryForAddress", loader_entry, 2, &result) == 2);
        CHECK(entry == 0x418013ff);
        CHECK(invoke(bits, "msvcrt.dll", "__iob_func", NULL, 0, &result) == 2);
    }
#endif
    const uint64_t allocation[] = {0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE};
    CHECK(!invoke(bits, "kernel32.dll", "VirtualAlloc", allocation, 4, &result) && result);
    const uint64_t address = result;
    _Alignas(8) unsigned char region[80];
    memset(region, 0x6d, sizeof(region));
    const unsigned region_bytes = bits == 32 ? 28 : sizeof(MEMORY_BASIC_INFORMATION);
    if (bits == 32) {
        const uint64_t short_query[] = {address, (uintptr_t)(region + 8), region_bytes - 1};
        CHECK(!invoke(bits, "kernel32.dll", "VirtualQuery", short_query, 3, &result) && !result && GetLastError() == ERROR_BAD_LENGTH);
        for (unsigned i = 0; i < sizeof(region); ++i) CHECK(region[i] == 0x6d);
    }
    const uint64_t query_region[] = {address, (uintptr_t)(region + 8), region_bytes};
    CHECK(!invoke(bits, "kernel32.dll", "VirtualQuery", query_region, 3, &result) && result == region_bytes);
    uint64_t observed_base = 0;
    memcpy(&observed_base, region + 8, bits / 8);
    CHECK(observed_base == address);
    for (unsigned i = 0; i < 8; ++i) CHECK(region[i] == 0x6d);
    for (unsigned i = 8 + region_bytes; i < sizeof(region); ++i) CHECK(region[i] == 0x6d);
    const uint64_t release[] = {address, 0, MEM_RELEASE};
    CHECK(!invoke(bits, "kernel32.dll", "VirtualFree", release, 3, &result) && result);

    LARGE_INTEGER position;
    const uint64_t counter[] = {(uintptr_t)&position};
    CHECK(!invoke(bits, "kernel32.dll", "QueryPerformanceCounter", counter, 1, &result) && result && position.QuadPart > 0);
    const uint64_t open[] = {(uintptr_t)L"output\\auto.bin", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0};
    CHECK(!invoke(bits, "kernel32.dll", "CreateFileW", open, 7, &result) && result != UINT64_MAX);
    const uint64_t file = result;
    const uint64_t seek[] = {file, UINT64_C(0x100000005), (uintptr_t)&position, FILE_BEGIN};
    CHECK(!invoke(bits, "kernel32.dll", "SetFilePointerEx", seek, 4, &result) && result && position.QuadPart == INT64_C(0x100000005));
    const uint64_t rewind[] = {file, 0, 0, FILE_BEGIN};
    CHECK(!invoke(bits, "kernel32.dll", "SetFilePointerEx", rewind, 4, &result) && result);
    const unsigned char bytes[] = {0x41, 0x80, 0x13};
    DWORD written = 0;
    const uint64_t write[] = {file, (uintptr_t)bytes, sizeof(bytes), (uintptr_t)&written, 0};
    CHECK(!invoke(bits, "kernel32.dll", "WriteFile", write, 5, &result) && result && written == sizeof(bytes));
    const uint64_t close[] = {file};
    CHECK(!invoke(bits, "kernel32.dll", "CloseHandle", close, 1, &result) && result);
    Progress state = {.context = {.address_bits = bits, .callback = progress}};
    state.context.context = &state;
    const uint64_t copy[] = {(uintptr_t)L"output\\auto.bin", (uintptr_t)L"output\\auto-copy.bin", 0x1234, 0x13579bdf, 0, 0};
    const uint32_t copy_id = wani_pe_find_export("kernel32.dll", "CopyFileExW", bits);
    CHECK(!wani_pe_invoke(&state.context, copy_id, copy, ARRAYSIZE(copy), &result) && result);
    CHECK(!state.failed && state.calls >= 4 && state.nested);
    CHECK(copied_bytes(L"output\\auto-copy.bin") && copied_bytes(L"output\\auto-nested.bin"));
    const uint64_t invalid[] = {bits == 32 ? UINT32_MAX - 36 : UINT64_MAX - 36};
    CHECK(!invoke(bits, "kernel32.dll", "CloseHandle", invalid, 1, &result) && !result && GetLastError() == ERROR_INVALID_HANDLE);

    const uint64_t length[] = {(uintptr_t)"A\x80\x13"};
    CHECK(!invoke(bits, "msvcrt.dll", "strlen", length, 1, &result) && result == 3);
    const uint64_t status[] = {0xc0000008};
    CHECK(!invoke(bits, "ntdll.dll", "RtlNtStatusToDosError", status, 1, &result) && result == ERROR_INVALID_HANDLE);
    CHECK(wani_pe_find_export("ntdll.dll", "GetFileAttributesW", bits) == UINT32_MAX);
    CHECK(wani_pe_find_export("kernel32.dll", "GetfileAttributesW", bits) == UINT32_MAX);
    CHECK(wani_pe_find_export("KeRnEl32.DlL", "GetFileAttributesW", bits) != UINT32_MAX);
    CHECK(wani_pe_find_export("kernel32.dll", "GetFileAttributesW", 16) == UINT32_MAX);
    CHECK(!invoke(bits, "kernel32.dll", "RemoveDirectoryW", query, 1, &result) && result);
    return 0;
}

static int critical_layout(void)
{
    struct { uint32_t before, words[6], after; } record = {.before = 0x9137, .after = 0x7139};
    uint64_t result;
    const uint64_t initialize[] = {(uintptr_t)record.words, 4000, 0x01000000};
    SetLastError(0x7139);
    CHECK(!invoke(32, "kernel32.dll", "InitializeCriticalSectionEx", initialize, 3, &result) && result);
    CHECK(GetLastError() == 0x7139 && record.words[1] == UINT32_MAX && record.words[5] == 0x01000fa0);
    const uint64_t section[] = {(uintptr_t)record.words};
    CHECK(!invoke(32, "ntdll.dll", "RtlEnterCriticalSection", section, 1, &result) && !result);
    CHECK(!invoke(32, "kernel32.dll", "TryEnterCriticalSection", section, 1, &result) && result);
    CHECK(record.words[2] == 2 && record.words[3] == GetCurrentThreadId());
    CHECK(!invoke(32, "kernel32.dll", "LeaveCriticalSection", section, 1, &result));
    CHECK(!invoke(32, "ntdll.dll", "RtlLeaveCriticalSection", section, 1, &result) && !result);
    const uint64_t spin[] = {section[0], 29};
    CHECK(!invoke(32, "kernelbase.dll", "SetCriticalSectionSpinCount", spin, 2, &result) && result == 4000);
    CHECK(record.words[5] == 0x0100001d);
    CHECK(!invoke(32, "ntdll.dll", "RtlDeleteCriticalSection", section, 1, &result) && !result);
    const uint64_t plain[] = {section[0], 17};
    CHECK(!invoke(32, "kernel32.dll", "InitializeCriticalSectionAndSpinCount", plain, 2, &result) && result);
    CHECK(!invoke(32, "kernel32.dll", "DeleteCriticalSection", section, 1, &result));
    const uint64_t debug[] = {section[0], 0, 0x10000000};
    CHECK(!invoke(32, "ntdll.dll", "RtlInitializeCriticalSectionEx", debug, 3, &result) && !result);
    CHECK(record.words[0] && record.words[0] != UINT32_MAX);
    CHECK(((uint32_t*)(uintptr_t)record.words[0])[1] == (uint32_t)section[0]);
    CHECK(!invoke(32, "kernel32.dll", "DeleteCriticalSection", section, 1, &result));
    const uint64_t invalid[] = {section[0], 0, 0x11000000};
    CHECK(!invoke(32, "kernel32.dll", "InitializeCriticalSectionEx", invalid, 3, &result) && !result && GetLastError() == 87);
    CHECK(!invoke(32, "ntdll.dll", "RtlInitializeCriticalSectionEx", invalid, 3, &result) && result == 0xc000000d);
    CHECK(record.before == 0x9137 && record.after == 0x7139);
    return 0;
}

static int heap_address_width(void)
{
    uint64_t heap, result;
    CHECK(!invoke(32, "kernel32.dll", "GetProcessHeap", NULL, 0, &heap));
    void* native = HeapAlloc(GetProcessHeap(), 0, 131073);
    CHECK(native && HeapFree(GetProcessHeap(), 0, native));
    const uint64_t allocate[] = {heap, HEAP_ZERO_MEMORY, 17};
    CHECK(!invoke(32, "kernel32.dll", "HeapAlloc", allocate, 3, &result) && result && result <= UINT32_MAX);
    unsigned char* bytes = (void*)(uintptr_t)result;
    CHECK(!bytes[0] && !bytes[16]);
    bytes[0] = 0x91;
    bytes[16] = 0x37;
    const uint64_t grow[] = {heap, HEAP_ZERO_MEMORY, result, 131073};
    CHECK(!invoke(32, "ntdll.dll", "RtlReAllocateHeap", grow, 4, &result) && result && result <= UINT32_MAX - 131072);
    bytes = (void*)(uintptr_t)result;
    CHECK(bytes[0] == 0x91 && bytes[16] == 0x37 && !bytes[17] && !bytes[131072]);
    const uint64_t shrink[] = {heap, HEAP_REALLOC_IN_PLACE_ONLY, result, 1};
    CHECK(!invoke(32, "kernel32.dll", "HeapReAlloc", shrink, 4, &result) && result == (uintptr_t)bytes && bytes[0] == 0x91);
    const uint64_t release[] = {heap, 0, result};
    CHECK(!invoke(32, "ntdll.dll", "RtlFreeHeap", release, 3, &result) && result);
    return 0;
}

static int startup_layout(void)
{
#ifdef __wasm64__
    unsigned char* storage = VirtualAlloc((void*)(uintptr_t)UINT64_C(0x200000000), 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(storage);
    memcpy(storage, L"Title\0Desktop", 28);
    storage[64] = 0x91; storage[65] = 0x37; storage[66] = 0x71;
    RTL_USER_PROCESS_PARAMETERS* parameters = NtCurrentTeb()->Peb->ProcessParameters;
    RTL_USER_PROCESS_PARAMETERS saved = *parameters;
    parameters->WindowTitle = (UNICODE_STRING){10, 12, (WCHAR*)storage};
    parameters->Desktop = (UNICODE_STRING){14, 16, (WCHAR*)(storage + 12)};
    parameters->RuntimeInfo = (UNICODE_STRING){2, 3, (WCHAR*)(storage + 64)};
    parameters->dwX = 0x1379; parameters->dwFlags = 0;
    uint32_t words[18];
    for (unsigned index = 0; index < ARRAYSIZE(words); ++index) words[index] = 0xa5a5a5a5;
    const uint64_t arguments[] = {(uintptr_t)words};
    uint64_t result;
    CHECK(!invoke(32, "kernel32.dll", "GetStartupInfoW", arguments, 1, &result));
    *parameters = saved;
    CHECK(words[0] == 68 && words[4] == 0x1379 && words[11] == 0);
    CHECK(!wcscmp((WCHAR*)(uintptr_t)words[2], L"Desktop") && !wcscmp((WCHAR*)(uintptr_t)words[3], L"Title"));
    CHECK(((uint16_t*)words)[25] == 3 && !memcmp((void*)(uintptr_t)words[13], storage + 64, 3));
    CHECK(words[14] == 0xa5a5a5a5 && words[15] == 0xa5a5a5a5 && words[16] == 0xa5a5a5a5 && words[17] == 0xa5a5a5a5);
    CHECK(VirtualFree(storage, 0, MEM_RELEASE));
#endif
    return 0;
}

static uintptr_t guest_pointer(uint64_t address, unsigned bits)
{
    uintptr_t value = 0;
    memcpy(&value, (const void*)(uintptr_t)address, bits / 8);
    return value;
}

static int string_exports(unsigned bits)
{
    uint64_t result;
    WCHAR text[] = L"abc";
    const uint64_t upper[] = {(uintptr_t)text, 3};
    CHECK(!invoke(bits, "user32.dll", "CharUpperBuffW", upper, 2, &result));
    CHECK(result == 3 && !wcscmp(text, L"ABC"));
    const uint64_t compare[] = {(uintptr_t)text, (uintptr_t)L"abc"};
    CHECK(!invoke(bits, "kernel32.dll", "lstrcmpiW", compare, 2, &result) && !result);
    CHECK(!invoke(bits, "kernel32.dll", "lstrcmpW", compare, 2, &result) && result);
    const char sjis[] = "\x81\x40x";
    const uint64_t next[] = {932, (uintptr_t)sjis, 0};
    CHECK(!invoke(bits, "user32.dll", "CharNextExA", next, 3, &result));
    CHECK(result == (uintptr_t)(sjis + 2));
    const uint64_t letter[] = {L'Q'}, digit[] = {L'1'};
    CHECK(!invoke(bits, "user32.dll", "IsCharAlphaW", letter, 1, &result) && result);
    CHECK(!invoke(bits, "user32.dll", "IsCharAlphaW", digit, 1, &result) && !result);
    RTL_OSVERSIONINFOEXW version = {.dwOSVersionInfoSize = sizeof(version)};
    const uint64_t args[] = {(uintptr_t)&version};
    CHECK(!invoke(bits, "ntdll.dll", "RtlGetVersion", args, 1, &result) && !result);
    CHECK(version.dwMajorVersion == 10 && version.dwPlatformId == VER_PLATFORM_WIN32_NT);
    return 0;
}

static int startup_arguments(unsigned bits)
{
    uint64_t count, cell, again;
    CHECK(!invoke(bits, "ucrtbase.dll", "__p___argc", NULL, 0, &count) && count);
    const int argc = *(const int*)(uintptr_t)count;
    CHECK(argc > 0);
    for (unsigned wide = 0; wide <= 1; ++wide) {
        const char* name = wide ? "__p___wargv" : "__p___argv";
        CHECK(!invoke(bits, "ucrtbase.dll", name, NULL, 0, &cell) && cell);
        CHECK(!invoke(bits, "ucrtbase.dll", name, NULL, 0, &again) && again == cell);
        const uintptr_t table = guest_pointer(cell, bits);
        CHECK(table && !guest_pointer(table + argc * (bits / 8), bits));
        for (int i = 0; i < argc; ++i) {
            const uintptr_t entry = guest_pointer(table + i * (bits / 8), bits);
            CHECK(entry);
            if (wide) CHECK(!wcscmp((const WCHAR*)entry, (*__p___wargv())[i]));
            else CHECK(!strcmp((const char*)entry, (*__p___argv())[i]));
        }

        name = wide ? "_get_initial_wide_environment" : "_get_initial_narrow_environment";
        uint64_t env;
        CHECK(!invoke(bits, "ucrtbase.dll", name, NULL, 0, &env));
        CHECK(!invoke(bits, "ucrtbase.dll", name, NULL, 0, &again) && again == env);
        WCHAR** env_w = wide ? _get_initial_wide_environment() : NULL;
        char** env_a = wide ? NULL : _get_initial_narrow_environment();
        CHECK(!!env == (wide ? !!env_w : !!env_a));
        if (!env) continue;
        size_t index = 0;
        while (wide ? env_w[index] != NULL : env_a[index] != NULL) {
            const uintptr_t entry = guest_pointer(env + index * (bits / 8), bits);
            CHECK(entry);
            if (wide) CHECK(!wcscmp((const WCHAR*)entry, env_w[index]));
            else CHECK(!strcmp((const char*)entry, env_a[index]));
            ++index;
        }
        CHECK(!guest_pointer(env + index * (bits / 8), bits));
    }
    return 0;
}

int main(void)
{
    struct { uint32_t before; CPINFO value; uint32_t after; } cp = {.before = 0x9137, .after = 0x7139};
    uint64_t cp_result;
    for (unsigned bits = 32; bits <= sizeof(void*) * 8; bits += 32) {
        CHECK(!startup_arguments(bits));
        CHECK(!string_exports(bits));
        const uint64_t cp_args[] = {CP_UTF8, (uintptr_t)&cp.value};
        CHECK(!invoke(bits, "kernel32.dll", "GetCPInfo", cp_args, 2, &cp_result) && cp_result);
        CHECK(cp.value.MaxCharSize == 4 && cp.value.DefaultChar[0] == '?' && !cp.value.DefaultChar[1]);
        for (unsigned i = 0; i < sizeof(cp.value.LeadByte); ++i) CHECK(!cp.value.LeadByte[i]);
        CHECK(cp.before == 0x9137 && cp.after == 0x7139);
        const uint64_t null_args[] = {CP_UTF8, 0};
        CHECK(!invoke(bits, "kernelbase.dll", "GetCPInfo", null_args, 2, &cp_result) && !cp_result);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }
    CHECK(!startup_layout());
    struct { uint32_t before, words[17], after; } startup = {.before = 0x9137, .after = 0x7139};
    uint64_t startup_result;
    const uint64_t startup_args[] = {(uintptr_t)startup.words};
    SetLastError(0x3197);
    CHECK(!invoke(32, "kernel32.dll", "GetStartupInfoW", startup_args, 1, &startup_result));
    CHECK(startup.words[0] == 68 && GetLastError() == 0x3197);
    CHECK(startup.before == 0x9137 && startup.after == 0x7139);
    if (startup.words[11] & STARTF_USESTDHANDLES) {
        CHECK(wani_pe_decode_handle(32, startup.words[15]) == (uintptr_t)GetStdHandle(STD_OUTPUT_HANDLE));
        CHECK(wani_pe_decode_handle(32, startup.words[16]) == (uintptr_t)GetStdHandle(STD_ERROR_HANDLE));
    }
    CHECK(!invoke(32, "kernel32.dll", "GetStartupInfoA", startup_args, 1, &startup_result));
    CHECK(startup.words[0] == 68 && startup.before == 0x9137 && startup.after == 0x7139);
    CHECK(!heap_address_width());
    CHECK(!critical_layout());
    CHECK(!crt_invalid_context());
    typedef WCHAR* (WINAPI* Combine)(WCHAR*, const WCHAR*, const WCHAR*);
    HMODULE paths = LoadLibraryW(L"shlwapi.dll");
    CHECK(paths);
    Combine combine = (Combine)GetProcAddress(paths, "PathCombineW");
    WCHAR combined[MAX_PATH];
    CHECK(combine && combine(combined, L"C:\\base", L"leaf") == combined &&
        !wcscmp(combined, L"C:\\base\\leaf"));
    CHECK(FreeLibrary(paths));
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    HMODULE user = GetModuleHandleW(L"user32.dll");
    CHECK(user && GetProcAddress(user, "CharUpperBuffW"));
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE crt = GetModuleHandleW(L"msvcrt.dll");
    CHECK(kernel && nt && crt);
    typedef size_t (__cdecl *Length)(const char*);
    Length length = (Length)GetProcAddress(crt, "strlen");
    CHECK(length && length("A\x80\x13") == 3);
    CHECK(GetProcAddress(kernel, "CreateThread") && GetProcAddress(crt, "printf"));
    CHECK(GetProcAddress(nt, "RtlNtStatusToDosError"));
    CHECK(!GetProcAddress(kernel, "RtlNtStatusToDosError") && GetLastError() == ERROR_PROC_NOT_FOUND);
    CHECK(!check_width(32));
#ifdef _WIN64
    CHECK(!check_width(64));
#endif
    return 0;
}
