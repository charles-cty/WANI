/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Adapted from Wine dlls/msvcrt/except.c, Copyright 2000 Jon Griffiths.
 */
#include "crt-platform.h"
#include <float.h>
#include <process.h>
#include <signal.h>
#include "winternl.h"

/* Explicit C signals use guest state. CPU faults stay with the Wasm engine. */
static __sighandler_t handlers[NSIG];
static _Thread_local __sighandler_t exception_handlers[3];

static __sighandler_t* signal_slot(int number)
{
    switch (number) {
    case SIGSEGV: return &exception_handlers[0];
    case SIGILL: return &exception_handlers[1];
    case SIGFPE: return &exception_handlers[2];
    default: return &handlers[number];
    }
}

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
    BOOL handled;
    if (wani_pe_dispatch_signal(number, &handled)) return handled;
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
    return __atomic_exchange_n(signal_slot(number), handler, __ATOMIC_ACQ_REL);
}

int CDECL raise(int number)
{
    if (!valid_signal(number)) return -1;
    __sighandler_t* slot = signal_slot(number);
    __sighandler_t handler = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    while (handler != SIG_IGN && !__atomic_compare_exchange_n(slot, &handler,
        SIG_DFL, FALSE, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (handler == SIG_DFL) _exit(3);
    if (handler == SIG_IGN) return 0;
    if (number == SIGFPE || number == SIGILL || number == SIGSEGV) {
        EXCEPTION_POINTERS** current = (EXCEPTION_POINTERS**)__pxcptinfoptrs();
        EXCEPTION_POINTERS* previous = *current;
        *current = NULL;
        if (number == SIGFPE) {
            typedef void (CDECL* FloatingPointHandler)(int, int);
            int* code = __fpecode();
            const int previous_code = *code;
            *code = _FPE_EXPLICITGEN;
            ((FloatingPointHandler)handler)(number, _FPE_EXPLICITGEN);
            *code = previous_code;
        } else handler(number);
        *current = previous;
    } else handler(number);
    return 0;
}

int CDECL _XcptFilter(NTSTATUS code, EXCEPTION_POINTERS* pointers)
{
    int number, subtype = 0;
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION: number = SIGSEGV; break;
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_PRIV_INSTRUCTION: number = SIGILL; break;
    case EXCEPTION_FLT_DENORMAL_OPERAND: number = SIGFPE; subtype = _FPE_DENORMAL; break;
    case EXCEPTION_FLT_DIVIDE_BY_ZERO: number = SIGFPE; subtype = _FPE_ZERODIVIDE; break;
    case EXCEPTION_FLT_INEXACT_RESULT: number = SIGFPE; subtype = _FPE_INEXACT; break;
    case EXCEPTION_FLT_INVALID_OPERATION: number = SIGFPE; subtype = _FPE_INVALID; break;
    case EXCEPTION_FLT_OVERFLOW: number = SIGFPE; subtype = _FPE_OVERFLOW; break;
    case EXCEPTION_FLT_STACK_CHECK: number = SIGFPE; subtype = _FPE_STACKOVERFLOW; break;
    case EXCEPTION_FLT_UNDERFLOW: number = SIGFPE; subtype = _FPE_UNDERFLOW; break;
    default: return EXCEPTION_CONTINUE_SEARCH;
    }
    __sighandler_t* slot = signal_slot(number);
    __sighandler_t handler = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    while (handler != SIG_DFL && handler != SIG_IGN &&
        !__atomic_compare_exchange_n(slot, &handler, SIG_DFL, FALSE, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (handler == SIG_DFL) return EXCEPTION_CONTINUE_SEARCH;
    if (handler == SIG_IGN) return EXCEPTION_CONTINUE_EXECUTION;
    EXCEPTION_POINTERS** current = (EXCEPTION_POINTERS**)__pxcptinfoptrs();
    EXCEPTION_POINTERS* previous = *current;
    *current = pointers;
    if (number == SIGFPE) {
        typedef void (CDECL* FloatingPointHandler)(int, int);
        int* code = __fpecode();
        const int previous_code = *code;
        *code = subtype;
        ((FloatingPointHandler)handler)(number, subtype);
        *code = previous_code;
    } else handler(number);
    *current = previous;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int CDECL __CppXcptFilter(NTSTATUS code, EXCEPTION_POINTERS* pointers)
{
    (void)code;
    (void)pointers;
    return EXCEPTION_CONTINUE_SEARCH;
}

/* CRT startup uses these Wine per-thread exception and termination fields. */
void** CDECL __current_exception(void) { return (void**)&msvcrt_get_thread_data()->exc_record; }
void** CDECL __current_exception_context(void) { return (void**)&msvcrt_get_thread_data()->ctx_record; }
int* CDECL __processing_throw(void) { return &msvcrt_get_thread_data()->processing_throw; }

void CDECL terminate(void)
{
    thread_data_t* data = msvcrt_get_thread_data();
    if (data->terminate_handler) data->terminate_handler();
    abort();
}
void CDECL unexpected(void)
{
    thread_data_t* data = msvcrt_get_thread_data();
    if (data->unexpected_handler) data->unexpected_handler();
    terminate();
}
terminate_function CDECL set_terminate(terminate_function function)
{
    thread_data_t* data = msvcrt_get_thread_data();
    terminate_function previous = data->terminate_handler;
    data->terminate_handler = function;
    return previous;
}
terminate_function CDECL _get_terminate(void) { return msvcrt_get_thread_data()->terminate_handler; }
unexpected_function CDECL set_unexpected(unexpected_function function)
{
    thread_data_t* data = msvcrt_get_thread_data();
    unexpected_function previous = data->unexpected_handler;
    data->unexpected_handler = function;
    return previous;
}
unexpected_function CDECL _get_unexpected(void) { return msvcrt_get_thread_data()->unexpected_handler; }
