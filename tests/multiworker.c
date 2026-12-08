/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "win32-check.h"

typedef struct Child { HANDLE process, thread; DWORD id; } Child;

static int spawn(const char* image, const char* mode, unsigned tag, HANDLE file, BOOL suspended, Child* child)
{
    WCHAR path[512], command[1024];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, image, -1, path, ARRAYSIZE(path)));
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" %hs %u %llu", path, mode, tag,
        (unsigned long long)(uintptr_t)file) > 0);
    UNICODE_STRING name, arguments;
    RtlInitUnicodeString(&name, path);
    RtlInitUnicodeString(&arguments, command);
    RTL_USER_PROCESS_PARAMETERS* parameters;
    CHECK(!RtlCreateProcessParametersEx(&parameters, &name, NULL, NULL, &arguments,
        NULL, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED));
    PS_CREATE_INFO creation = {.Size = sizeof(creation)};
    const NTSTATUS status = NtCreateUserProcess(&child->process, &child->thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, file ? PROCESS_CREATE_FLAGS_INHERIT_HANDLES : 0,
        suspended ? THREAD_CREATE_FLAGS_CREATE_SUSPENDED : 0, parameters, &creation, NULL);
    RtlDestroyProcessParameters(parameters);
    CHECK(!status);
    child->id = GetProcessId(child->process);
    CHECK(child->id && child->id != GetCurrentProcessId());
    return 0;
}

static int marker(const char* kind, unsigned tag)
{
    char name[96];
    CHECK(snprintf(name, sizeof(name), "C:\\output\\%s-%u", kind, tag) > 0);
    HANDLE file = CreateFileA(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    return 0;
}

static int wait_marker(const char* kind, unsigned tag)
{
    char name[96];
    CHECK(snprintf(name, sizeof(name), "C:\\output\\%s-%u", kind, tag) > 0);
    const ULONGLONG deadline = GetTickCount64() + 10000;
    while (GetFileAttributesA(name) == INVALID_FILE_ATTRIBUTES) {
        CHECK(GetTickCount64() < deadline);
        Sleep(1);
    }
    return 0;
}

static int finish(Child* child, DWORD expected)
{
    CHECK(WaitForSingleObject(child->process, 10000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(child->process, &code) && code == expected);
    CHECK(CloseHandle(child->thread) && CloseHandle(child->process));
    return 0;
}

static int rejected(const char* image, NTSTATUS expected)
{
    WCHAR path[512];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, image, -1, path, ARRAYSIZE(path)));
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
    RTL_USER_PROCESS_PARAMETERS* parameters;
    CHECK(!RtlCreateProcessParametersEx(&parameters, &name, NULL, NULL, &name,
        NULL, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED));
    HANDLE process = (HANDLE)(uintptr_t)0x1380, thread = (HANDLE)(uintptr_t)0x8130;
    PS_CREATE_INFO creation = {.Size = sizeof(creation)};
    const NTSTATUS status = NtCreateUserProcess(&process, &thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, 0, 0, parameters, &creation, NULL);
    RtlDestroyProcessParameters(parameters);
    CHECK(status == expected && process == (HANDLE)(uintptr_t)0x1380 && thread == (HANDLE)(uintptr_t)0x8130);
    CHECK(creation.State == PsCreateInitialState);
    return 0;
}

static int leaf(const char* mode, unsigned tag, HANDLE file)
{
    if (!strcmp(mode, "blocked-output")) {
        static const unsigned char bytes[4096] = {13, 81, 0, 255};
        CHECK(!marker("writing", tag));
        for (;;) {
            DWORD count;
            CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, sizeof(bytes), &count, NULL));
        }
    }
    if (!strcmp(mode, "detached")) {
        CHECK(!marker("ready", tag) && !wait_marker("release", tag));
        CHECK(!marker("closed-handles", tag));
        return 37;
    }
    if (!strcmp(mode, "trap")) { CHECK(!marker("trap", tag)); __builtin_trap(); }
    if (!strcmp(mode, "linger")) { CHECK(!marker("linger", tag)); for (;;) Sleep(1); }
    if (!strcmp(mode, "quick")) return 37;
    HANDLE gate = OpenMutexW(SYNCHRONIZE, FALSE, L"wani-workers-gate");
    CHECK(gate && !marker("ready", tag));
    CHECK(WaitForSingleObject(gate, 10000) == WAIT_OBJECT_0 && ReleaseMutex(gate) && CloseHandle(gate));
    HANDLE lock = OpenMutexW(SYNCHRONIZE, FALSE, L"wani-workers-counter");
    CHECK(lock);
    for (unsigned iteration = 0; iteration < 31; ++iteration) {
        CHECK(WaitForSingleObject(lock, 5000) == WAIT_OBJECT_0);
        DWORD count;
        uint32_t value;
        LARGE_INTEGER zero = {.QuadPart = 0};
        CHECK(SetFilePointerEx(file, zero, NULL, FILE_BEGIN));
        CHECK(ReadFile(file, &value, sizeof(value), &count, NULL) && count == sizeof(value));
        value += tag;
        CHECK(SetFilePointerEx(file, zero, NULL, FILE_BEGIN));
        CHECK(WriteFile(file, &value, sizeof(value), &count, NULL) && count == sizeof(value));
        CHECK(ReleaseMutex(lock));
        SwitchToThread();
    }
    CHECK(CloseHandle(lock) && CloseHandle(file));
    return tag;
}

static int branch(const char* image, unsigned tag)
{
    Child grandchild;
    CHECK(!spawn(image, "linger", tag, NULL, FALSE, &grandchild));
    CHECK(!wait_marker("linger", tag) && !marker("branch", tag));
    for (;;) Sleep(1);
}

static int compiling(void)
{
    Child pending;
    CHECK(!spawn("C:\\slow.exe", "quick", 0, NULL, FALSE, &pending));
    return 99;
}

int main(int argc, char** argv)
{
    CHECK(argc >= 2);
    if (argc == 4 && !strcmp(argv[1], "quota")) {
        Child first;
        CHECK(!spawn(argv[2], "quick", 0, NULL, TRUE, &first));
        CHECK(!rejected(argv[3], (NTSTATUS)0xc0000044u));
        CHECK(TerminateProcess(first.process, 73) && !finish(&first, 73));
        for (unsigned i = 0; i < 12; ++i) {
            CHECK(!rejected("C:\\missing-worker.wasm", (NTSTATUS)0xc0000034u));
            CHECK(!spawn(argv[3], "quick", 0, NULL, FALSE, &first) && !finish(&first, 37));
        }
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "compiling")) return compiling();
    if (argc == 4 && !strcmp(argv[1], "branch")) return branch(argv[0], (unsigned)strtoul(argv[2], NULL, 10));
    if (argc == 4 && strcmp(argv[1], "root") && strcmp(argv[1], "exit") && strcmp(argv[1], "cancel") && strcmp(argv[1], "blocked"))
        return leaf(argv[1], (unsigned)strtoul(argv[2], NULL, 10), (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 10));
    CHECK(argc == 4 && (!strcmp(argv[1], "root") || !strcmp(argv[1], "exit") || !strcmp(argv[1], "cancel") || !strcmp(argv[1], "blocked")));
    const char* images[] = {argv[2], argv[3]};
    if (!strcmp(argv[1], "blocked")) {
        Child blocked, waiting, sibling;
        CHECK(!spawn(images[0], "blocked-output", 93, NULL, FALSE, &blocked));
        CHECK(!wait_marker("writing", 93));
        Sleep(100);
        CHECK(!spawn(images[1], "blocked-output", 94, NULL, FALSE, &waiting));
        CHECK(!wait_marker("writing", 94));
        Sleep(100);
        const ULONGLONG started = GetTickCount64();
        CHECK(TerminateProcess(waiting.process, 74) && !finish(&waiting, 74));
        CHECK(!spawn(images[1], "quick", 0, NULL, FALSE, &sibling) && !finish(&sibling, 37));
        CHECK(GetTickCount64() - started < 3000);
        CHECK(TerminateProcess(blocked.process, 73) && !finish(&blocked, 73));
        return 0;
    }
    if (!strcmp(argv[1], "cancel")) {
        Child compiler, sibling;
        CHECK(!spawn(images[0], "compiling", 0, NULL, FALSE, &compiler));
        const ULONGLONG deadline = GetTickCount64() + 10000;
        while (GetFileAttributesW(L"C:\\output\\compiler-started") == INVALID_FILE_ATTRIBUTES) {
            CHECK(GetTickCount64() < deadline);
            Sleep(1);
        }
        CHECK(!spawn(images[1], "quick", 0, NULL, FALSE, &sibling));
        CHECK(!finish(&sibling, 37));
        const ULONGLONG started = GetTickCount64();
        CHECK(TerminateProcess(compiler.process, 73) && !finish(&compiler, 73));
        CHECK(GetTickCount64() - started < 3000);
        CHECK(!spawn(images[1], "quick", 0, NULL, FALSE, &sibling) && !finish(&sibling, 37));
        return 0;
    }
    if (!strcmp(argv[1], "exit")) {
        Child first, second;
        CHECK(!spawn(images[0], "branch", 91, NULL, FALSE, &first));
        CHECK(!spawn(images[1], "linger", 92, NULL, FALSE, &second));
        CHECK(!wait_marker("branch", 91) && !wait_marker("linger", 92));
        return 0;
    }
    HANDLE gate = CreateMutexW(NULL, TRUE, L"wani-workers-gate");
    HANDLE lock = CreateMutexW(NULL, FALSE, L"wani-workers-counter");
    CHECK(gate && lock);
    SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};
    HANDLE file = CreateFileW(L"C:\\output\\counter.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
        &inherit, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    uint32_t value = 0;
    DWORD count;
    CHECK(WriteFile(file, &value, sizeof(value), &count, NULL) && count == sizeof(value));
    const unsigned tags[] = {13,37,81};
    Child children[3];
    for (unsigned i = 0; i < 3; ++i) CHECK(!spawn(images[i % 2], "counter", tags[i], file, TRUE, &children[i]));
    CHECK(children[0].id != children[1].id && children[1].id != children[2].id && children[0].id != children[2].id);
    for (unsigned i = 0; i < 3; ++i) CHECK(ResumeThread(children[i].thread) == 1);
    for (unsigned i = 0; i < 3; ++i) CHECK(!wait_marker("ready", tags[i]));
    Child crashed;
    CHECK(!spawn(images[1], "trap", 7, NULL, FALSE, &crashed));
    CHECK(!wait_marker("trap", 7) && WaitForSingleObject(crashed.process, 10000) == WAIT_OBJECT_0);
    DWORD crashed_code;
    CHECK(GetExitCodeProcess(crashed.process, &crashed_code) && crashed_code != 0 &&
        CloseHandle(crashed.thread) && CloseHandle(crashed.process));
    CHECK(ReleaseMutex(gate));
    for (unsigned i = 0; i < 3; ++i) CHECK(!finish(&children[i], tags[i]));
    LARGE_INTEGER zero = {.QuadPart = 0};
    CHECK(SetFilePointerEx(file, zero, NULL, FILE_BEGIN));
    CHECK(ReadFile(file, &value, sizeof(value), &count, NULL) && count == sizeof(value));
    CHECK(value == 31 * (13 + 37 + 81));
    CHECK(CloseHandle(file) && CloseHandle(gate) && CloseHandle(lock));
    Child tree;
    CHECK(!spawn(images[0], "branch", 19, NULL, FALSE, &tree));
    CHECK(!wait_marker("branch", 19));
    CHECK(TerminateProcess(tree.process, 73) && !finish(&tree, 73));
    Child detached;
    CHECK(!spawn(images[1], "detached", 97, NULL, FALSE, &detached));
    CHECK(!wait_marker("ready", 97));
    // The child must pass its barrier after both control handles are closed.
    CHECK(CloseHandle(detached.thread) && CloseHandle(detached.process));
    CHECK(!marker("release", 97) && !wait_marker("closed-handles", 97));
    for (unsigned i = 0; i < 12; ++i) {
        Child quick;
        CHECK(!spawn(images[i % 2], "quick", i, NULL, FALSE, &quick));
        CHECK(!finish(&quick, 37));
    }
    return 0;
}
