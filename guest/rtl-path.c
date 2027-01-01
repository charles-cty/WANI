/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Path algorithms adapted from Wine dlls/ntdll/path.c.
 */
#include "wine-host.h"
#include "winnls.h"

static BOOL separator(WCHAR c) { return c == '\\' || c == '/'; }

RTL_PATH_TYPE WINAPI RtlDetermineDosPathNameType_U(const WCHAR* path)
{
    if (separator(path[0])) {
        if (!separator(path[1])) return RtlPathTypeRooted;
        if (path[2] != '.' && path[2] != '?') return RtlPathTypeUncAbsolute;
        if (separator(path[3])) return RtlPathTypeLocalDevice;
        return path[3] ? RtlPathTypeUncAbsolute : RtlPathTypeRootLocalDevice;
    }
    if (!path[0] || path[1] != ':') return RtlPathTypeRelative;
    return separator(path[2]) ? RtlPathTypeDriveAbsolute : RtlPathTypeDriveRelative;
}

/* Return the device name's byte length and byte offset, as in ntdll. */
ULONG WINAPI RtlIsDosDeviceName_U(const WCHAR* path)
{
    if (!path) return 0;
    const RTL_PATH_TYPE type = RtlDetermineDosPathNameType_U(path);
    if (type == RtlPathTypeUncAbsolute) return 0;
    if (type == RtlPathTypeLocalDevice) return 0;
    const WCHAR* start = path + (type == RtlPathTypeDriveAbsolute || type == RtlPathTypeDriveRelative ? 2 : 0);
    for (const WCHAR* p = start; *p; ++p) if (separator(*p)) start = p + 1;
    const WCHAR* end = start + wcslen(start);
    if (end > start && end[-1] == ':') --end;
    while (end > start && (end[-1] == ' ' || end[-1] == '.')) --end;
    const SIZE_T units = end - start;
    BOOL found = units == 3 && (!wcsnicmp(start, L"AUX", 3) || !wcsnicmp(start, L"CON", 3) ||
        !wcsnicmp(start, L"NUL", 3) || !wcsnicmp(start, L"PRN", 3));
    if (units == 4 && (!wcsnicmp(start, L"COM", 3) || !wcsnicmp(start, L"LPT", 3)))
        found = (start[3] >= '1' && start[3] <= '9') || start[3] == 0xb9 || start[3] == 0xb2 || start[3] == 0xb3;
    if (units == 6 && !wcsnicmp(start, L"CONIN$", 6)) found = TRUE;
    if (units == 7 && !wcsnicmp(start, L"CONOUT$", 7)) found = TRUE;
    return found ? ((ULONG)(start - path) * 2 << 16) | (ULONG)units * 2 : 0;
}

BOOLEAN WINAPI RtlDoesFileExists_U(const WCHAR* path)
{
    UNICODE_STRING name;
    if (!RtlDosPathNameToNtPathName_U(path, &name, NULL, NULL)) return FALSE;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    FILE_BASIC_INFORMATION info;
    const NTSTATUS status = NtQueryAttributesFile(&attributes, &info);
    RtlFreeUnicodeString(&name);
    return status == STATUS_SUCCESS;
}

ULONG WINAPI RtlDosSearchPath_U(const WCHAR* paths, const WCHAR* search, const WCHAR* extension,
    ULONG capacity, WCHAR* output, WCHAR** part)
{
    if (RtlDetermineDosPathNameType_U(search) != RtlPathTypeRelative)
        return RtlDoesFileExists_U(search) ? RtlGetFullPathName_U(search, capacity, output, part) : 0;
    if (wcschr(search, '.')) extension = NULL;
    const SIZE_T tail = wcslen(search), suffix = extension ? wcslen(extension) : 0;
    while (*paths) {
        const WCHAR* end = paths;
        while (*end && *end != ';') ++end;
        const SIZE_T directory = end - paths;
        const SIZE_T units = directory + tail + suffix + 2;
        if (units > WANI_MAX_PATH_BYTES) return 0;
        WCHAR* name = RtlAllocateHeap(GetProcessHeap(), 0, units * sizeof(WCHAR));
        if (!name) return 0;
        memcpy(name, paths, directory * sizeof(WCHAR));
        SIZE_T used = directory;
        if (used && !separator(name[used - 1])) name[used++] = '\\';
        memcpy(name + used, search, tail * sizeof(WCHAR));
        used += tail;
        if (suffix) memcpy(name + used, extension, suffix * sizeof(WCHAR));
        name[used + suffix] = 0;
        const BOOLEAN exists = RtlDoesFileExists_U(name);
        const ULONG result = exists ? RtlGetFullPathName_U(name, capacity, output, part) : 0;
        RtlFreeHeap(GetProcessHeap(), 0, name);
        if (exists) return result;
        paths = *end ? end + 1 : end;
    }
    return 0;
}

BOOLEAN WINAPI RtlIsNameLegalDOS8Dot3(const UNICODE_STRING* name, OEM_STRING* oem, BOOLEAN* spaces)
{
    if ((name->Length & 1) || name->Length > 24) return FALSE;
    WCHAR wide[12];
    const int units = name->Length / sizeof(WCHAR);
    if (units && !LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, name->Buffer, units, wide, units))
        return FALSE;
    char bytes[12];
    uint32_t count = 0;
    if (units && wani_text_convert(WANI_UTF16_TO_OEM, wide, name->Length, bytes, sizeof(bytes), &count))
        return FALSE;
    if (oem) {
        if (count > oem->MaximumLength) return FALSE;
        memcpy(oem->Buffer, bytes, count);
        oem->Length = count;
    }
    if (count && bytes[0] == '.') {
        if (count != 1 && (count != 2 || bytes[1] != '.')) return FALSE;
        if (spaces) *spaces = FALSE;
        return TRUE;
    }
    int dot = -1;
    BOOLEAN got_spaces = FALSE;
    for (unsigned i = 0; i < count; ++i) {
        const unsigned char c = bytes[i];
        if (!c || strchr("*?<>|\"+=,;[]:/\\\345", c)) return FALSE;
        if (c == ' ') {
            if (!i || i + 1 == count || bytes[i + 1] == '.') return FALSE;
            got_spaces = TRUE;
        } else if (c == '.') {
            if (dot >= 0) return FALSE;
            dot = i;
        }
    }
    if (dot < 0 ? count > 8 : dot > 8 || count - dot > 4 || dot + 1 == count) return FALSE;
    if (spaces) *spaces = got_spaces;
    return TRUE;
}

static NTSTATUS search_path(BOOL include_current, WCHAR** result)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    UNICODE_STRING variable = RTL_CONSTANT_STRING(L"PATH"), value = {0};
    NTSTATUS status = RtlQueryEnvironmentVariable_U(NULL, &variable, &value);
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_VARIABLE_NOT_FOUND && status)
        return status;
    const SIZE_T environment_bytes = status == STATUS_VARIABLE_NOT_FOUND ? 0 : value.Length;
    const WCHAR* image = NtCurrentTeb()->Peb->ProcessParameters->ImagePathName.Buffer;
    WCHAR image_buffer[WANI_MAX_PATH_BYTES];
    if (!image) {
        if (!GetModuleFileNameW(NULL, image_buffer, ARRAYSIZE(image_buffer))) return STATUS_NAME_TOO_LONG;
        image = image_buffer;
    }
    SIZE_T directory = 0;
    if (image) for (SIZE_T i = 0; image[i]; ++i) if (separator(image[i])) directory = i;
    const SIZE_T prefix = directory ? directory + 1 : 0;
    const SIZE_T current = include_current ? 2 : 0;
    const SIZE_T bytes = (prefix + current + 1) * sizeof(WCHAR) + environment_bytes;
    if (bytes > WANI_MAX_ENVIRONMENT_BYTES) return STATUS_NAME_TOO_LONG;
    WCHAR* path = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (!path) return STATUS_NO_MEMORY;
    if (directory) { memcpy(path, image, directory * sizeof(WCHAR)); path[directory] = ';'; }
    if (include_current) { path[prefix] = '.'; path[prefix + 1] = ';'; }
    if (environment_bytes) {
        value.Buffer = path + prefix + current;
        value.MaximumLength = environment_bytes + sizeof(WCHAR);
        status = RtlQueryEnvironmentVariable_U(NULL, &variable, &value);
        if (status) { RtlFreeHeap(GetProcessHeap(), 0, path); return status; }
    }
    *result = path;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlGetSearchPath(WCHAR** result) { return search_path(TRUE, result); }
NTSTATUS WINAPI RtlGetExePath(const WCHAR* name, WCHAR** result)
{
    UNICODE_STRING key = RTL_CONSTANT_STRING(L"NoDefaultCurrentDirectoryInExePath"), value = {0};
    const BOOL current = wcschr(name, '\\') ||
        RtlQueryEnvironmentVariable_U(NULL, &key, &value) == STATUS_VARIABLE_NOT_FOUND;
    return search_path(current, result);
}
void WINAPI RtlReleasePath(WCHAR* path) { RtlFreeHeap(GetProcessHeap(), 0, path); }

BOOLEAN WINAPI RtlTimeToSecondsSince1970(const LARGE_INTEGER* time, ULONG* seconds)
{
    const ULONGLONG elapsed = (ULONGLONG)time->QuadPart - UINT64_C(116444736000000000);
    const ULONGLONG value = elapsed / 10000000;
    if (value > UINT32_MAX) return FALSE;
    *seconds = value;
    return TRUE;
}
