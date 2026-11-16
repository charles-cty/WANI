// SPDX-License-Identifier: Apache-2.0
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include <stdint.h>

extern "C" {
uintptr_t __security_cookie;
uintptr_t __security_cookie_complement;
void worker_main();
}

// This entry point runs before any /GS-protected function. The broker supplies
// a cryptographic cookie in the suspended process's command line.
extern "C" void worker_entry()
{
    const auto peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    const auto& command = peb->ProcessParameters->CommandLine;
    const auto count = command.Length / sizeof(wchar_t);
    if (count != 62 || command.Buffer[41] != L' ') __fastfail(2);
    uintptr_t cookie = 0;
    for (unsigned index = 42; index < 62; ++index) {
        const wchar_t character = command.Buffer[index];
        if (character < L'0' || character > L'9') __fastfail(2);
        const auto digit = static_cast<unsigned>(character - L'0');
        if (cookie > (UINTPTR_MAX - digit) / 10) __fastfail(2);
        cookie = cookie * 10 + digit;
    }
    if (!cookie || cookie > UINT64_C(0x0000ffffffffffff)) __fastfail(2);
    __security_cookie = cookie;
    __security_cookie_complement = ~cookie;
    worker_main();
    __fastfail(7);
}
