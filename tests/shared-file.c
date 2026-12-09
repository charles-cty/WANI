/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "Shared file check failed at %d, error %u\n", __LINE__, (unsigned)GetLastError()); \
    return __LINE__; } } while (0)

static const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

static int run(const char* role, int mapped)
{
    const int owner = !strcmp(role, "owner");
    const int peer = !strcmp(role, "peer");
    const int recover = !strcmp(role, "recover");
    CHECK(owner || peer || recover);
    HANDLE file = CreateFileW(L"shared.bin", GENERIC_READ | GENERIC_WRITE, sharing, NULL,
        owner ? CREATE_NEW : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    DWORD count = 0;
    if (owner) {
        CHECK(WriteFile(file, "A\0\x81", 3, &count, NULL) && count == 3);
        CHECK(LockFile(file, 17, 0, 3, 0));
    } else {
        CHECK(peer ? (!LockFile(file, 17, 0, 3, 0) && GetLastError() == ERROR_LOCK_VIOLATION) :
            (LockFile(file, 17, 0, 3, 0) && UnlockFile(file, 17, 0, 3, 0)));
        CHECK(LockFile(file, 20, 0, 1, 0) && UnlockFile(file, 20, 0, 1, 0));
    }

    HANDLE section = NULL;
    volatile unsigned char* view = NULL;
    if (mapped) {
        section = CreateFileMappingW(file, NULL, PAGE_READWRITE, 0, 65536, NULL);
        CHECK(section);
        view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(view);
        CHECK(CloseHandle(section));
        CHECK(view[0] == 'A' && view[2] == 0x81);
        if (peer) view[1] = 0xa7;
        if (recover) CHECK(view[1] == 0xa7);
    } else if (peer) {
        LARGE_INTEGER offset = {.QuadPart = 1};
        CHECK(SetFilePointerEx(file, offset, NULL, FILE_BEGIN));
        const unsigned char byte = 0xa7;
        CHECK(WriteFile(file, &byte, 1, &count, NULL) && count == 1);
    }

    if (owner) {
        puts("READY");
        CHECK(!fflush(stdout));
        const ULONGLONG deadline = GetTickCount64() + 15000;
        while (GetFileAttributesW(L"release") == INVALID_FILE_ATTRIBUTES) {
            CHECK(GetTickCount64() < deadline);
            Sleep(1);
        }
        if (mapped) CHECK(view[1] == 0xa7);
        CHECK(UnlockFile(file, 17, 0, 3, 0));
    }
    if (mapped) {
        CHECK(CloseHandle(file));
        CHECK(FlushViewOfFile((const void*)view, 0));
        CHECK(UnmapViewOfFile((const void*)view));
    } else {
        CHECK(FlushFileBuffers(file) && CloseHandle(file));
    }
    puts("PASS");
    return 0;
}

int main(int argc, char** argv)
{
    CHECK(argc == 3);
    return run(argv[1], !strcmp(argv[2], "mapping"));
}
