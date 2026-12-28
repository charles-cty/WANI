/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <setjmp.h>
#include <intrin.h>
#include <xmmintrin.h>

__declspec(dllimport) int __cdecl __intrinsic_setjmp(jmp_buf, void*);
__declspec(dllimport) int __cdecl __intrinsic_setjmpex(jmp_buf, void*);

static volatile LONG unwound;

static void check_teb(void)
{
    if ((DWORD)__readgsqword(0x48) != GetCurrentThreadId()) ExitProcess(91);
}

__declspec(noinline) static void jump_with_finally(jmp_buf buffer, int value)
{
    __try {
        longjmp(buffer, value);
    } __finally {
        check_teb();
        ++unwound;
    }
}

static int check_raw(int requested)
{
    jmp_buf buffer;
    unsigned initial = _mm_getcsr();
    int value = __intrinsic_setjmp(buffer, NULL);
    if (!value) {
        _mm_setcsr((initial & ~_MM_ROUND_MASK) | _MM_ROUND_DOWN);
        jump_with_finally(buffer, requested);
        return 92;
    }
    check_teb();
    if (value != (requested ? requested : 1) || unwound || _mm_getcsr() != initial) return 93;
    return 0;
}

static int check_unwind(void)
{
    jmp_buf buffer;
    _JUMP_BUFFER* saved = (_JUMP_BUFFER*)buffer;
    /* The first save obtains this function's stack frame for the second save. */
    if (__intrinsic_setjmp(buffer, NULL)) return 94;
    int value = __intrinsic_setjmpex(buffer, (void*)saved->Rsp);
    if (!value) {
        if (!saved->Frame || saved->Frame != saved->Rsp) return 95;
        jump_with_finally(buffer, 37);
        return 96;
    }
    check_teb();
    return value == 37 && unwound == 1 ? 0 : 97;
}

int pe_start(void)
{
    int result = check_raw(0);
    if (!result) result = check_raw(-17);
    if (!result) result = check_unwind();
    return result;
}
