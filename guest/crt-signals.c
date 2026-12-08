/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Adapted from Wine dlls/msvcrt/except.c, Copyright 2000 Jon Griffiths.
 */
#include "crt-platform.h"
#include <float.h>
#include <process.h>
#include <signal.h>

/* Explicit C signals use guest state. CPU faults stay with the Wasm engine. */
static __sighandler_t handlers[NSIG];

static BOOL valid_signal(int number)
{
    switch (number) {
    case SIGABRT: case SIGFPE: case SIGILL: case SIGSEGV:
    case SIGINT: case SIGTERM: case SIGBREAK:
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOL WINAPI console_signal(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return FALSE;
    const int number = event == CTRL_C_EVENT ? SIGINT : SIGBREAK;
    const __sighandler_t handler = __atomic_load_n(&handlers[number], __ATOMIC_ACQUIRE);
    if (handler == SIG_DFL) return FALSE;
    if (handler != SIG_IGN) handler(number);
    return TRUE;
}

void msvcrt_init_signals(void)
{
    if (!SetConsoleCtrlHandler(console_signal, TRUE)) __builtin_trap();
}
void msvcrt_free_signals(void)
{
    SetConsoleCtrlHandler(console_signal, FALSE);
}

void** CDECL __pxcptinfoptrs(void)
{
    return (void**)&msvcrt_get_thread_data()->xcptinfo;
}

__sighandler_t CDECL signal(int number, __sighandler_t handler)
{
    if (!valid_signal(number) || handler == SIG_ERR) return SIG_ERR;
    return __atomic_exchange_n(&handlers[number], handler, __ATOMIC_ACQ_REL);
}

int CDECL raise(int number)
{
    if (!valid_signal(number)) return -1;
    __sighandler_t handler = __atomic_load_n(&handlers[number], __ATOMIC_ACQUIRE);
    while (handler != SIG_IGN && !__atomic_compare_exchange_n(&handlers[number], &handler,
        SIG_DFL, FALSE, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (handler == SIG_DFL) _exit(3);
    if (handler == SIG_IGN) return 0;
    if (number == SIGFPE || number == SIGILL || number == SIGSEGV) {
        EXCEPTION_POINTERS** current = (EXCEPTION_POINTERS**)__pxcptinfoptrs();
        EXCEPTION_POINTERS* previous = *current;
        *current = NULL;
        if (number == SIGFPE) {
            typedef void (CDECL* FloatingPointHandler)(int, int);
            ((FloatingPointHandler)handler)(number, _FPE_EXPLICITGEN);
        } else handler(number);
        *current = previous;
    } else handler(number);
    return 0;
}
