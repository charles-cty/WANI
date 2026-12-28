/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_CRT_PLATFORM_H
#define WANI_CRT_PLATFORM_H

#include "msvcrt.h"
#include <objbase.h>
#include "wine-debug.h"
#include "common/guest_abi.h"
#include "crt-hooks.h"
#include "crt-domain.h"
#include "pe.h"

/* The Wine formatter calls these readers only for a Windows guest va_list. */
printf_arg wani_crt_printf_arg(void*, int position, int type, int format, int wide, int precision);
unsigned wani_crt_printf_bits(void*);
int wani_crt_printf_count(void*, int position, int written, unsigned bytes);
void wani_crt_printf_unsupported(void*);
void wani_crt_printf_limit(void*);
int wani_crt_printf_rounding(void*);
int wani_crt_printf_output(void*, int count);
int wani_crt_printf_file(unsigned, FILE*, const void*, _locale_t, int wide, void*);
void* wani_crt_allocate_streams(size_t count, size_t size);
void wani_crt_free_streams(void*);
int wani_crt_scan_active(void);
int wani_crt_scan_failed(void);
int wani_crt_scan_narrow_default(void);
unsigned wani_crt_scan_bits(void);
uint64_t wani_crt_scan_argument(int pointer);
void wani_crt_scan_store(void*, const void*, unsigned bytes);
void wani_crt_scan_limit(void);
unsigned wani_crt_scan_character(unsigned value, int converting);
int wani_crt_scan_rounding(void);
int wani_crt_scan_string(unsigned options, const void*, size_t, const void*, int wide);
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

#ifndef WANI_NATIVE_PE
/* Use Wasm square-root instructions in Wine's CPU-specific helpers. */
static inline float asm_sqrtf(float value) { return __builtin_sqrtf(value); }
static inline double asm_sqrt(double value) { return __builtin_sqrt(value); }
#endif

#endif
