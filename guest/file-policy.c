/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* File copy and temporary file operations adapted from Wine's kernelbase/file.c.
 * Copyright 1993 John Burton
 * Copyright 1996, 2004 Alexandre Julliard
 * Copyright 2008 Jeff Zaroyko
 */
#include "wine-host.h"

typedef struct CopyProgress {
    LPPROGRESS_ROUTINE legacy;
    PCOPYFILE2_PROGRESS_ROUTINE modern;
    void* context;
    const BOOL* cancel;
} CopyProgress;

BOOL WINAPI MoveFileW(const WCHAR* source, const WCHAR* destination)
{
    return MoveFileExW(source, destination, MOVEFILE_COPY_ALLOWED);
}

BOOL WINAPI MoveFileWithProgressA(const char* source, const char* destination, LPPROGRESS_ROUTINE progress,
    void* context, DWORD flags)
{
    WCHAR* wide_source = file_name_AtoW(source, TRUE);
    if (!wide_source) return FALSE;
    WCHAR* wide_destination = destination ? file_name_AtoW(destination, TRUE) : NULL;
    const BOOL moved = (!destination || wide_destination) &&
        MoveFileWithProgressW(wide_source, wide_destination, progress, context, flags);
    const DWORD error = GetLastError();
    HANDLE heap = GetProcessHeap();
    if (wide_destination) HeapFree(heap, 0, wide_destination);
    HeapFree(heap, 0, wide_source);
    SetLastError(error);
    return moved;
}

BOOL WINAPI MoveFileExA(const char* source, const char* destination, DWORD flags)
{
    return MoveFileWithProgressA(source, destination, NULL, NULL, flags);
}

BOOL WINAPI MoveFileA(const char* source, const char* destination)
{
    return MoveFileExA(source, destination, MOVEFILE_COPY_ALLOWED);
}

static DWORD report_copy(CopyProgress* progress, const COPYFILE2_MESSAGE* message, LARGE_INTEGER size,
    LARGE_INTEGER transferred, HANDLE input, HANDLE output)
{
    DWORD action = PROGRESS_CONTINUE;
    if (progress->modern) action = progress->modern(message, progress->context);
    if (progress->legacy && (message->Type == COPYFILE2_CALLBACK_STREAM_STARTED ||
                             message->Type == COPYFILE2_CALLBACK_CHUNK_FINISHED)) {
        action = progress->legacy(size, transferred, size, transferred, 1,
            message->Type == COPYFILE2_CALLBACK_STREAM_STARTED ? CALLBACK_STREAM_SWITCH : CALLBACK_CHUNK_FINISHED,
            input, output, progress->context);
    }
    if (progress->cancel && __atomic_load_n(progress->cancel, __ATOMIC_RELAXED)) return PROGRESS_CANCEL;
    if (action == PROGRESS_QUIET) {
        progress->legacy = NULL;
        progress->modern = NULL;
        action = PROGRESS_CONTINUE;
    }
    return action;
}

static BOOL copy_file(const WCHAR* source, const WCHAR* target, DWORD flags, CopyProgress progress)
{
    if (flags & ~COPY_FILE_FAIL_IF_EXISTS) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    if (!source || !target) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (progress.cancel && __atomic_load_n(progress.cancel, __ATOMIC_RELAXED)) {
        SetLastError(ERROR_REQUEST_ABORTED);
        return FALSE;
    }
    const DWORD chunk = WANI_MAX_TRANSFER_BYTES;
    const BOOL cancellable = progress.legacy || progress.modern || progress.cancel;
    const HANDLE heap = GetProcessHeap();
    char* buffer = cancellable ? HeapAlloc(heap, 0, chunk) : NULL;
    if (cancellable && !buffer) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    HANDLE input = CreateFileW(source, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, 0, NULL);
    HANDLE output = INVALID_HANDLE_VALUE;
    BOOL copied = FALSE;
    DWORD action = PROGRESS_CONTINUE;
    LARGE_INTEGER size = {0}, transferred = {0};
    ULARGE_INTEGER total = {0};
    if (input == INVALID_HANDLE_VALUE) goto done;

    IO_STATUS_BLOCK io;
    FILE_BASIC_INFORMATION info;
    if (!set_ntstatus(NtQueryInformationFile(input, &io, &info, sizeof(info), FileBasicInformation))) goto done;
    info.FileAttributes &= FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM |
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_TEMPORARY;
    if (!GetFileSizeEx(input, &size)) goto done;
    /* Apply read-only after copying so cancellation can remove the new file. */
    const DWORD initial_attributes = cancellable ? info.FileAttributes & ~FILE_ATTRIBUTE_READONLY : info.FileAttributes;
    output = CreateFileW(target, GENERIC_WRITE | (cancellable ? DELETE : 0), FILE_SHARE_READ, NULL,
        (flags & COPY_FILE_FAIL_IF_EXISTS) ? CREATE_NEW : CREATE_ALWAYS, initial_attributes, NULL);
    if (output == INVALID_HANDLE_VALUE) goto done;

    total.QuadPart = (ULONGLONG)size.QuadPart;
    if (!cancellable) {
        LARGE_INTEGER position = {0};
        while (position.QuadPart < size.QuadPart) {
            const ULONG length = (ULONG)min((LONGLONG)chunk, size.QuadPart - position.QuadPart);
            const NTSTATUS status = NtCopyFileChunk(input, output, NULL, &io, length,
                &position, &position, NULL, NULL, 0);
            if (status == STATUS_END_OF_FILE) break;
            if (!set_ntstatus(status)) goto done;
            position.QuadPart += io.Information;
            if (io.Information < length) break;
        }
        copied = TRUE;
        goto done;
    }
    const COPYFILE2_MESSAGE started = {.Type = COPYFILE2_CALLBACK_STREAM_STARTED,
        .Info.StreamStarted = {1, 0, input, output, total, total}};
    action = report_copy(&progress, &started, size, transferred, input, output);
    if (action != PROGRESS_CONTINUE) goto done;

    ULONGLONG chunk_number = 0;
    for (;;) {
        DWORD count;
        if (!ReadFile(input, buffer, chunk, &count, NULL)) goto done;
        if (!count) break;
        if (progress.modern) {
            const COPYFILE2_MESSAGE started = {.Type = COPYFILE2_CALLBACK_CHUNK_STARTED,
                .Info.ChunkStarted = {1, 0, input, output, {.QuadPart = chunk_number}, {.QuadPart = count},
                    total, total}};
            action = report_copy(&progress, &started, size, transferred, input, output);
            if (action != PROGRESS_CONTINUE) goto done;
        }
        for (DWORD offset = 0; offset < count;) {
            DWORD written;
            if (!WriteFile(output, buffer + offset, count - offset, &written, NULL)) goto done;
            if (!written) {
                SetLastError(ERROR_WRITE_FAULT);
                goto done;
            }
            offset += written;
        }
        if (progress.legacy || progress.modern || progress.cancel) {
            transferred.QuadPart += count;
            const ULARGE_INTEGER completed = {.QuadPart = (ULONGLONG)transferred.QuadPart};
            const COPYFILE2_MESSAGE finished = {.Type = COPYFILE2_CALLBACK_CHUNK_FINISHED,
                .Info.ChunkFinished = {1, 0, input, output, {.QuadPart = chunk_number}, {.QuadPart = count},
                    total, completed, total, completed}};
            action = report_copy(&progress, &finished, size, transferred, input, output);
            if (action != PROGRESS_CONTINUE) goto done;
        }
        ++chunk_number;
    }
    copied = TRUE;
done:
    {
        DWORD error = copied ? ERROR_SUCCESS : GetLastError();
        if (progress.modern && (copied || action != PROGRESS_CONTINUE)) {
            const ULARGE_INTEGER completed = {.QuadPart = (ULONGLONG)transferred.QuadPart};
            const COPYFILE2_MESSAGE finished = {.Type = COPYFILE2_CALLBACK_STREAM_FINISHED,
                .Info.StreamFinished = {1, 0, input, output, total, completed, total, completed}};
            if (action == PROGRESS_CONTINUE)
                action = report_copy(&progress, &finished, size, transferred, input, output);
            else
                progress.modern(&finished, progress.context);
        }
        if (copied && action == PROGRESS_CONTINUE) {
            const NTSTATUS status = NtSetInformationFile(output, &io, &info, sizeof(info), FileBasicInformation);
            if (status) error = RtlNtStatusToDosError(status);
        }
        if (action == PROGRESS_CANCEL) {
            FILE_DISPOSITION_INFORMATION remove = {TRUE};
            const NTSTATUS status = NtSetInformationFile(output, &io, &remove, sizeof(remove), FileDispositionInformation);
            error = status ? RtlNtStatusToDosError(status) : ERROR_REQUEST_ABORTED;
        } else if (action == PROGRESS_STOP) {
            error = ERROR_REQUEST_ABORTED;
        } else if (progress.modern && action == COPYFILE2_PROGRESS_PAUSE) {
            error = ERROR_REQUEST_PAUSED;
        } else if (action != PROGRESS_CONTINUE) {
            error = ERROR_NOT_SUPPORTED;
        }
        if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
        if (output != INVALID_HANDLE_VALUE) CloseHandle(output);
        if (buffer) HeapFree(heap, 0, buffer);
        SetLastError(error);
        return error == ERROR_SUCCESS;
    }
}

HRESULT WINAPI CopyFile2(const WCHAR* source, const WCHAR* target, COPYFILE2_EXTENDED_PARAMETERS* parameters)
{
    if (parameters && parameters->dwSize != sizeof(*parameters)) return E_INVALIDARG;
    CopyProgress progress = {0};
    if (parameters) progress = (CopyProgress){.modern = parameters->pProgressRoutine,
        .context = parameters->pvCallbackContext, .cancel = parameters->pfCancel};
    return copy_file(source, target, parameters ? parameters->dwCopyFlags : 0, progress)
        ? S_OK : HRESULT_FROM_WIN32(GetLastError());
}

BOOL WINAPI CopyFileExW(const WCHAR* source, const WCHAR* target, LPPROGRESS_ROUTINE progress,
    void* context, BOOL* cancel, DWORD flags)
{
    return copy_file(source, target, flags, (CopyProgress){.legacy = progress, .context = context, .cancel = cancel});
}

BOOL WINAPI CopyFileExA(const char* source, const char* target, LPPROGRESS_ROUTINE progress,
    void* context, BOOL* cancel, DWORD flags)
{
    if (!source || !target) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    WCHAR* wide_source = file_name_AtoW(source, TRUE);
    if (!wide_source) return FALSE;
    WCHAR* wide_target = file_name_AtoW(target, TRUE);
    const BOOL copied = wide_target && CopyFileExW(wide_source, wide_target, progress, context, cancel, flags);
    const DWORD error = GetLastError();
    if (wide_target) HeapFree(GetProcessHeap(), 0, wide_target);
    HeapFree(GetProcessHeap(), 0, wide_source);
    SetLastError(error);
    return copied;
}

BOOL WINAPI CopyFileA(const char* source, const char* target, BOOL fail_if_exists)
{
    return CopyFileExA(source, target, NULL, NULL, NULL, fail_if_exists ? COPY_FILE_FAIL_IF_EXISTS : 0);
}

DWORD WINAPI GetTempPathW(DWORD capacity, WCHAR* output)
{
    WCHAR path[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(L"TMP", path, ARRAYSIZE(path));
    if (!length) length = GetEnvironmentVariableW(L"TEMP", path, ARRAYSIZE(path));
    if (!length) length = GetEnvironmentVariableW(L"USERPROFILE", path, ARRAYSIZE(path));
    if (!length) length = GetCurrentDirectoryW(ARRAYSIZE(path), path);
    if (!length) return 0;
    if (length >= ARRAYSIZE(path)) {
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
