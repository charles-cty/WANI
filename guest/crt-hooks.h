/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_CRT_HOOKS_H
#define WANI_CRT_HOOKS_H

#include "windef.h"
#include <stdint.h>

/* The Wine algorithms call these WANI-owned process and thread operations. */
HANDLE wani_crt_console_handle(DWORD);
struct _exception;
BOOL wani_crt_math_error(struct _exception*, int* handled);
BOOL wani_crt_invalid_parameter(const WCHAR*, const WCHAR*, const WCHAR*, unsigned, uintptr_t);
BOOL wani_pe_dispatch_signal(int, BOOL*);
DECLSPEC_NORETURN void wani_crt_exit(int code);
void wani_crt_report_error(const WCHAR* lead, const WCHAR* message);
uintptr_t wani_crt_beginthread(void (CDECL* entry)(void*), unsigned stack_size, void* argument);
uintptr_t wani_crt_beginthreadex(void* security, unsigned stack_size, unsigned (CDECL* entry)(void*),
    void* argument, unsigned flags, unsigned* thread_id);

#endif
