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

void msvcrt_init_signals(void) { memset(handlers, 0, sizeof(handlers)); }
void msvcrt_free_signals(void) { memset(handlers, 0, sizeof(handlers)); }

void** CDECL __pxcptinfoptrs(void)
{
    return (void**)&msvcrt_get_thread_data()->xcptinfo;
}

__sighandler_t CDECL signal(int number, __sighandler_t handler)
{
    if (!valid_signal(number) || handler == SIG_ERR) return SIG_ERR;
    const __sighandler_t previous = handlers[number];
    handlers[number] = handler;
    return previous;
}

int CDECL raise(int number)
{
    if (!valid_signal(number)) return -1;
    const __sighandler_t handler = handlers[number];
    if (handler == SIG_DFL) _exit(3);
    if (handler == SIG_IGN) return 0;
    handlers[number] = SIG_DFL;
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
