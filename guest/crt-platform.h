/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_CRT_PLATFORM_H
#define WANI_CRT_PLATFORM_H

#include "msvcrt.h"
#include <objbase.h>
#include "wine-debug.h"
#include "common/guest_abi.h"
#include "crt-hooks.h"
#include "crt-domain.h"
typedef struct {
    _locale_t locale;
    unsigned short* pctype;
    unsigned int codepage;
    int collate_codepage;
    LCID handles[LC_MAX - LC_MIN + 1];
    int mb_cur_max;
    BOOL initial;
} wani_crt_locale_state;
wani_crt_locale_state* wani_crt_current_locale(void);
void* wani_crt_allocate_thread_data(SIZE_T bytes);
void wani_crt_free_thread_data(void* data);
#define MSVCRT_locale (wani_crt_current_locale()->locale)
#define MSVCRT__pctype (wani_crt_current_locale()->pctype)
#define MSVCRT___lc_codepage (wani_crt_current_locale()->codepage)
#define MSVCRT___lc_collate_cp (wani_crt_current_locale()->collate_codepage)
#define MSVCRT___lc_handle (wani_crt_current_locale()->handles)
#define MSVCRT___mb_cur_max (wani_crt_current_locale()->mb_cur_max)
#define initial_locale (wani_crt_current_locale()->initial)
#define _stdio_common_vfprintf __stdio_common_vfprintf

/* Use Wasm square-root instructions in Wine's CPU-specific helpers. */
static inline float asm_sqrtf(float value) { return __builtin_sqrtf(value); }
static inline double asm_sqrt(double value) { return __builtin_sqrt(value); }

#endif
