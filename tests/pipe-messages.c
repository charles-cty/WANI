/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "win32-check.h"

typedef struct Writer { HANDLE pipe; unsigned tag; } Writer;
enum { large_bytes = 13091 };

static DWORD WINAPI write_large(void* context)
{
    const Writer* writer = context;
    unsigned char data[large_bytes];
    for (unsigned i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i * 37 + writer->tag);
    DWORD count;
    return !WriteFile(writer->pipe, data, sizeof(data), &count, NULL) || count != sizeof(data);
}

int main(void)
{
    WCHAR name[128];
    CHECK(swprintf(name, ARRAYSIZE(name), L"\\\\.\\pipe\\wani-message-%lu", GetCurrentProcessId()) > 0);
    HANDLE server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 37, 37, 1000, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    HANDLE client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE);
    DWORD count, mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(client, &mode, NULL, NULL));
    CHECK(WriteFile(client, "ABCDEFGHIJK", 11, &count, NULL) && count == 11);
    CHECK(WriteFile(client, "12345", 5, &count, NULL) && count == 5);
    unsigned char data[256];
    DWORD available, left;
    CHECK(PeekNamedPipe(server, data, 4, &count, &available, &left));
    CHECK(count == 4 && available == 16 && left == 7 && !memcmp(data, "ABCD", 4));
    CHECK(!ReadFile(server, data, 4, &count, NULL) && GetLastError() == ERROR_MORE_DATA && count == 4);
    CHECK(!memcmp(data, "ABCD", 4));
    CHECK(ReadFile(server, data, sizeof(data), &count, NULL) && count == 7 && !memcmp(data, "EFGHIJK", 7));
    CHECK(ReadFile(server, data, sizeof(data), &count, NULL) && count == 5 && !memcmp(data, "12345", 5));
    DWORD type;
    CHECK(GetNamedPipeInfo(server, &type, NULL, NULL, NULL) && (type & PIPE_TYPE_MESSAGE));
    CHECK(GetNamedPipeHandleStateW(server, &mode, NULL, NULL, NULL, NULL, 0) && mode == PIPE_READMODE_MESSAGE);
    mode = PIPE_READMODE_BYTE;
    CHECK(SetNamedPipeHandleState(server, &mode, NULL, NULL));
    CHECK(WriteFile(client, "abc", 3, &count, NULL) && count == 3);
    CHECK(WriteFile(client, "de", 2, &count, NULL) && count == 2);
    CHECK(ReadFile(server, data, 5, &count, NULL) && count == 5 && !memcmp(data, "abcde", 5));
    mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(server, &mode, NULL, NULL));
    CHECK(WriteFile(client, "", 0, &count, NULL) && !count);
    CHECK(ReadFile(server, data, sizeof(data), &count, NULL) && !count);
    CHECK(WriteFile(client, "Z", 1, &count, NULL) && count == 1);
    CHECK(ReadFile(server, data, sizeof(data), &count, NULL) && count == 1 && data[0] == 'Z');
    Writer writers[2] = {{client, 0x13}, {client, 0x81}};
    HANDLE threads[2];
    for (unsigned i = 0; i < 2; ++i) {
        threads[i] = CreateThread(NULL, 0, write_large, &writers[i], 0, NULL);
        CHECK(threads[i]);
    }
    unsigned seen = 0;
    for (unsigned message = 0; message < 2; ++message) {
        unsigned used = 0, tag = 0;
        for (;;) {
            const BOOL complete = ReadFile(server, data, 211, &count, NULL);
            CHECK(complete || GetLastError() == ERROR_MORE_DATA);
            CHECK(count && count <= 211 && used + count <= large_bytes);
            if (!used) {
                tag = data[0];
                CHECK(tag == 0x13 || tag == 0x81);
                const unsigned bit = tag == 0x13 ? 1 : 2;
                CHECK(!(seen & bit));
                seen |= bit;
            }
            for (unsigned i = 0; i < count; ++i) CHECK(data[i] == (unsigned char)((used + i) * 37 + tag));
            used += count;
            if (complete) { CHECK(used == large_bytes); break; }
        }
    }
    CHECK(seen == 3);
    for (unsigned i = 0; i < 2; ++i) {
        DWORD code;
        CHECK(WaitForSingleObject(threads[i], 3000) == WAIT_OBJECT_0 &&
            GetExitCodeThread(threads[i], &code) && !code && CloseHandle(threads[i]));
    }
    /* Native synchronous file objects serialize controls behind a server
       write. Guest controls can cancel it directly; both sides must discard
       the old connection's message before another client uses the handle. */
#ifdef __wasm__
    Writer interrupted = {server, 0x59};
    HANDLE receiver = client;
#else
    Writer interrupted = {client, 0x59};
    HANDLE receiver = server;
#endif
    HANDLE pending = CreateThread(NULL, 0, write_large, &interrupted, 0, NULL);
    CHECK(pending);
    const ULONGLONG deadline = GetTickCount64() + 3000;
    do {
        CHECK(PeekNamedPipe(receiver, NULL, 0, NULL, &available, NULL));
        CHECK(GetTickCount64() < deadline);
        if (!available) SwitchToThread();
    } while (!available);
    CHECK(DisconnectNamedPipe(server));
    CHECK(WaitForSingleObject(pending, 3000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeThread(pending, &code) && code == 1 && CloseHandle(pending));
    CHECK(CloseHandle(client));
    mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    CHECK(SetNamedPipeHandleState(server, &mode, NULL, NULL));
    CHECK(!ConnectNamedPipe(server, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE);
    mode = PIPE_READMODE_MESSAGE | PIPE_WAIT;
    CHECK(SetNamedPipeHandleState(server, &mode, NULL, NULL));
    CHECK(WriteFile(client, "new", 3, &count, NULL) && count == 3);
    CHECK(ReadFile(server, data, sizeof(data), &count, NULL) && count == 3 && !memcmp(data, "new", 3));
    CHECK(CloseHandle(client) && CloseHandle(server));
    return 0;
}
