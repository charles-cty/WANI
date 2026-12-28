#include <windows.h>
#include <intrin.h>

extern "C" {
unsigned long _tls_index;
#pragma section(".tls", long, read, write)
#pragma section(".tls$ZZZ", long, read, write)
__declspec(allocate(".tls")) char tls_start;
__declspec(allocate(".tls$ZZZ")) char tls_end;
extern const IMAGE_TLS_DIRECTORY64 _tls_used = {
    reinterpret_cast<ULONGLONG>(&tls_start), reinterpret_cast<ULONGLONG>(&tls_end),
    reinterpret_cast<ULONGLONG>(&_tls_index), 0, 0, 0
};
__declspec(noreturn) void __cdecl __std_terminate()
{
    const auto terminate = reinterpret_cast<void (__cdecl*)()>(
        GetProcAddress(GetModuleHandleW(L"msvcrt.dll"), "?terminate@@YAXXZ"));
    if (!terminate) ExitProcess(90);
    terminate();
    __assume(0);
}
}

static __declspec(thread) LONG destroyed;
static __declspec(thread) LONG sequence;

static void check_teb()
{
    if (static_cast<DWORD>(__readgsqword(0x48)) != GetCurrentThreadId()) ExitProcess(81);
}

static void __cdecl terminated()
{
    check_teb();
    ExitProcess(73);
}

extern "C" void cxx_bridge(void (__cdecl*)(int), int);
extern "C" __declspec(dllimport) void cxx_dll_throw(void (__cdecl*)(int), int);

struct Guard {
    LONG value;
    ~Guard()
    {
        check_teb();
        ++destroyed;
        sequence = sequence * 10 + value;
    }
};

extern "C" __declspec(noinline) void cxx_throw(int value)
{
    Guard guard{1};
    throw value;
}

extern "C" __declspec(noinline) void cxx_rethrow(int value)
{
    Guard guard{2};
    try {
        cxx_bridge(cxx_throw, value);
    } catch (int caught) {
        check_teb();
        if (caught != value) ExitProcess(94);
        if (destroyed != 1) ExitProcess(100 + destroyed);
        if (sequence != 1) ExitProcess(150 + sequence);
        throw;
    }
}

static DWORD WINAPI run_thread(void*)
{
    destroyed = 0;
    sequence = 0;
    try {
        Guard guard{3};
        cxx_rethrow(37);
    } catch (int value) {
        check_teb();
        if (value != 37 || destroyed != 3 || sequence != 123) return 83;
    }
    try {
        cxx_dll_throw(cxx_throw, 19);
    } catch (...) {
        check_teb();
        if (destroyed != 4) return 84;
    }
    return 0;
}

__declspec(noinline) static void no_exception() noexcept
{
    cxx_throw(37);
}

extern "C" int pe_start()
{
    const WCHAR* command = GetCommandLineW();
    const DWORD length = lstrlenW(command);
    const WCHAR mode = length ? command[length - 1] : 0;
    if (mode == L'u' || mode == L'n') {
        using Handler = void (__cdecl*)();
        const auto set_terminate = reinterpret_cast<Handler (__cdecl*)(Handler)>(
            GetProcAddress(GetModuleHandleW(L"msvcrt.dll"), "?set_terminate@@YAP6AXXZP6AXXZ@Z"));
        if (!set_terminate) return 89;
        set_terminate(terminated);
        if (mode == L'u') cxx_throw(37);
        else no_exception();
        return 91;
    }
    DWORD result = run_thread(nullptr);
    if (result) return static_cast<int>(result);
    HANDLE threads[2]{};
    for (auto& thread : threads) {
        thread = CreateThread(nullptr, 0, run_thread, nullptr, 0, nullptr);
        if (!thread) return 85;
    }
    if (WaitForMultipleObjects(2, threads, TRUE, 10000) != WAIT_OBJECT_0) return 86;
    for (auto thread : threads) {
        if (!GetExitCodeThread(thread, &result) || result) return 87;
        CloseHandle(thread);
    }
    return destroyed == 4 && sequence == 1231 ? 0 : 88;
}
