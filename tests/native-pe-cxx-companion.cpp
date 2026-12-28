#include <windows.h>
#include <intrin.h>

extern "C" __declspec(noreturn) void __cdecl __std_terminate() { ExitProcess(92); }

extern "C" __declspec(dllexport) void cxx_dll_throw(void (__cdecl* thrower)(int), int value)
{
    try {
        thrower(value);
    } catch (int caught) {
        if (caught != value || static_cast<DWORD>(__readgsqword(0x48)) != GetCurrentThreadId()) ExitProcess(93);
        throw;
    }
}
