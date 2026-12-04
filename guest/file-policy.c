/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* File copy and temporary file operations adapted from Wine's kernelbase/file.c.
 * Copyright 1993 John Burton
 * Copyright 1996, 2004 Alexandre Julliard
 * Copyright 2008 Jeff Zaroyko
 */
#include "wine-host.h"

static BOOL copy_file(const WCHAR* source, const WCHAR* target, DWORD flags)
{
    if (flags & ~COPY_FILE_FAIL_IF_EXISTS) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    if (!source || !target) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const DWORD chunk = 65536;
    const HANDLE heap = GetProcessHeap();
    char* buffer = HeapAlloc(heap, 0, chunk);
    if (!buffer) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    HANDLE input = CreateFileW(source, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, 0, NULL);
    HANDLE output = INVALID_HANDLE_VALUE;
    BOOL copied = FALSE;
    if (input == INVALID_HANDLE_VALUE) goto done;

    IO_STATUS_BLOCK io;
    FILE_BASIC_INFORMATION info;
    if (!set_ntstatus(NtQueryInformationFile(input, &io, &info, sizeof(info), FileBasicInformation))) goto done;
    info.FileAttributes &= FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM |
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_TEMPORARY;
    output = CreateFileW(target, GENERIC_WRITE, FILE_SHARE_READ, NULL,
        (flags & COPY_FILE_FAIL_IF_EXISTS) ? CREATE_NEW : CREATE_ALWAYS, info.FileAttributes, NULL);
    if (output == INVALID_HANDLE_VALUE) goto done;

    for (;;) {
        DWORD count;
        if (!ReadFile(input, buffer, chunk, &count, NULL)) goto done;
        if (!count) break;
        for (DWORD offset = 0; offset < count;) {
            DWORD written;
            if (!WriteFile(output, buffer + offset, count - offset, &written, NULL)) goto done;
            if (!written) {
                SetLastError(ERROR_WRITE_FAULT);
                goto done;
            }
            offset += written;
        }
    }
    copied = set_ntstatus(NtSetInformationFile(output, &io, &info, sizeof(info), FileBasicInformation));
done:
    {
        const DWORD error = copied ? ERROR_SUCCESS : GetLastError();
        if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
        if (output != INVALID_HANDLE_VALUE) CloseHandle(output);
        HeapFree(heap, 0, buffer);
        SetLastError(error);
        return copied;
    }
}

HRESULT WINAPI CopyFile2(const WCHAR* source, const WCHAR* target, COPYFILE2_EXTENDED_PARAMETERS* parameters)
{
    if (parameters && parameters->dwSize != sizeof(*parameters)) return E_INVALIDARG;
    if (parameters && (parameters->pProgressRoutine || parameters->pfCancel))
        return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
    return copy_file(source, target, parameters ? parameters->dwCopyFlags : 0)
        ? S_OK : HRESULT_FROM_WIN32(GetLastError());
}

BOOL WINAPI CopyFileExW(const WCHAR* source, const WCHAR* target, LPPROGRESS_ROUTINE progress,
    void* context, BOOL* cancel, DWORD flags)
{
    (void)context;
    if (progress || cancel) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    return copy_file(source, target, flags);
}

DWORD WINAPI GetTempPathW(DWORD capacity, WCHAR* output)
{
    WCHAR path[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(L"TMP", path, ARRAYSIZE(path));
    if (!length) length = GetEnvironmentVariableW(L"TEMP", path, ARRAYSIZE(path));
    if (!length) length = GetEnvironmentVariableW(L"USERPROFILE", path, ARRAYSIZE(path));
    if (!length) {
        memcpy(path, L"O:\\", sizeof(L"O:\\"));
    } else if (length >= ARRAYSIZE(path)) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return 0;
    }
    length = GetFullPathNameW(path, ARRAYSIZE(path), path, NULL);
    if (!length) return 0;
    if (length > ARRAYSIZE(path) - 2) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return 0;
    }
    if (path[length - 1] != '\\') path[length++] = '\\';
    path[length] = 0;

    if (capacity <= length) {
        if (capacity) memset(output, 0, capacity * sizeof(WCHAR));
        return length + 1;
    }
    memcpy(output, path, (length + 1) * sizeof(WCHAR));
    memset(output + length + 1, 0, (min(capacity, 32767) - length - 1) * sizeof(WCHAR));
    return length;
}

static void write_temp_suffix(WCHAR* output, UINT unique)
{
    WCHAR digits[4];
    unsigned count = 0;
    do {
        digits[count++] = L"0123456789ABCDEF"[unique & 0xf];
        unique >>= 4;
    } while (unique);
    while (count) *output++ = digits[--count];
    memcpy(output, L".tmp", sizeof(L".tmp"));
}

UINT WINAPI GetTempFileNameW(const WCHAR* path, const WCHAR* prefix, UINT unique, WCHAR* output)
{
    if (!path || !output) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const unsigned limit = MAX_PATH - 14;
    unsigned length = 0;
    while (length <= limit && path[length]) ++length;
    if (length > limit) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return 0;
    }
    const DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        SetLastError(ERROR_DIRECTORY);
        return 0;
    }
    memcpy(output, path, length * sizeof(WCHAR));
    WCHAR* suffix = output + length;
    if (!length || (suffix[-1] != '\\' && suffix[-1] != '/')) *suffix++ = '\\';
    for (unsigned units = 0; prefix && units < 3 && *prefix; ++units) *suffix++ = *prefix++;

    unique &= 0xffff;
    if (unique) {
        write_temp_suffix(suffix, unique);
        return unique;
    }

    static UINT last;
    UINT start = GetTickCount() & 0xffff;
    const UINT previous = __atomic_load_n(&last, __ATOMIC_RELAXED);
    if (previous - start < 10) start = (previous + 1) & 0xffff;
    if (!start) start = 1;
    unique = start;
    do {
        write_temp_suffix(suffix, unique);
        HANDLE file = CreateFileW(output, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            __atomic_store_n(&last, unique, __ATOMIC_RELAXED);
            return unique;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_EXISTS && error != ERROR_SHARING_VIOLATION) return 0;
        unique = unique == 0xffff ? 1 : unique + 1;
    } while (unique != start);
    return 0;
}

UINT WINAPI GetTempFileNameA(const char* path, const char* prefix, UINT unique, char* output)
{
    if (!path || !output) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    WCHAR* wide_path = file_name_AtoW(path, FALSE);
    if (!wide_path) return 0;
    WCHAR* wide_prefix = prefix ? file_name_AtoW(prefix, TRUE) : NULL;
    if (prefix && !wide_prefix) return 0;

    unsigned prefix_units = 0;
    while (wide_prefix && prefix_units < 3 && wide_prefix[prefix_units]) ++prefix_units;
    DWORD required = file_name_WtoA(wide_path, -1, NULL, 0);
    if (prefix_units) required += file_name_WtoA(wide_prefix, prefix_units, NULL, 0);
    UINT result = 0;
    if (required + 9 > MAX_PATH) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
    } else {
        WCHAR name[MAX_PATH];
        result = GetTempFileNameW(wide_path, wide_prefix, unique, name);
        if (result) file_name_WtoA(name, -1, output, MAX_PATH);
    }
    if (wide_prefix) HeapFree(GetProcessHeap(), 0, wide_prefix);
    return result;
}
