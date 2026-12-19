/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include "win32-check.h"

static BYTE source[2 * 65536], target[sizeof(source) + 1];

int main(void)
{
    HANDLE file = CreateFileW(L"output\\chunks.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL,
        CREATE_NEW, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    HANDLE port = CreateIoCompletionPort(file, NULL, 77, 0);
    HANDLE process = GetCurrentProcess(), duplicate;
    CHECK(port && DuplicateHandle(process, file, process, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS));
    for (unsigned i = 0; i < sizeof(source); ++i) source[i] = (BYTE)(i + (i >> 16));

    OVERLAPPED op = {0}, *record;
    ULONG_PTR key;
    DWORD bytes;
    CHECK(!WriteFile(file, source, sizeof(source), NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CloseHandle(file));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &record, 3000));
    CHECK(key == 77 && record == &op && bytes == sizeof(source) && op.InternalHigh == bytes);

    /* The third chunk starts at EOF. The first two chunks form one successful read. */
    target[sizeof(source)] = 42;
    CHECK(!ReadFile(duplicate, target, sizeof(target), NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &record, 3000));
    CHECK(key == 77 && record == &op && bytes == sizeof(source) && op.InternalHigh == bytes);
    CHECK(!memcmp(source, target, bytes) && target[bytes] == 42);

    op.Offset = sizeof(source);
    CHECK(!ReadFile(duplicate, target, 1, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &record, 3000) && GetLastError() == ERROR_HANDLE_EOF);
    CHECK(key == 77 && record == &op && !bytes && !op.InternalHigh);

    /* Cancellation and final close can both race with the last native packet. */
    op.Offset = 0;
    for (int close = 0; close <= 1; ++close) {
        memset(target, 0, sizeof(target));
        CHECK(!ReadFile(duplicate, target, sizeof(source), NULL, &op) && GetLastError() == ERROR_IO_PENDING);
        if (close) CHECK(CloseHandle(duplicate));
        else CHECK(CancelIoEx(duplicate, &op) || GetLastError() == ERROR_NOT_FOUND);
        if (GetQueuedCompletionStatus(port, &bytes, &key, &record, 3000)) CHECK(bytes == sizeof(source));
        else CHECK(GetLastError() == ERROR_OPERATION_ABORTED && bytes < sizeof(source));
        CHECK(key == 77 && record == &op && bytes == op.InternalHigh && !memcmp(source, target, bytes));
        CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &record, 0) && !record && GetLastError() == WAIT_TIMEOUT);
    }
    CHECK(CloseHandle(port));
    return 0;
}
