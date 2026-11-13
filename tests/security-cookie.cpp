// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>
extern "C" {
uintptr_t __security_cookie = UINT64_C(0x000012345678abcd);
void __security_check_cookie(uintptr_t);
__declspec(dllimport) long __stdcall NtTerminateProcess(void*, long);
}
extern "C" void test_entry()
{
    __security_check_cookie(__security_cookie);
#ifdef WANI_COOKIE_FAILURE
    __security_check_cookie(__security_cookie ^ 1);
#endif
    NtTerminateProcess(reinterpret_cast<void*>(-1), 0);
}
