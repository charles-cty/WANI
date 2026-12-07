/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_CRT_PLATFORM_H
#define WANI_CRT_PLATFORM_H

#include "msvcrt.h"
#include <objbase.h>
#include "wine-debug.h"
#include "common/guest_abi.h"
#include "crt-hooks.h"
#define _stdio_common_vfprintf __stdio_common_vfprintf

/* Use Wasm square-root instructions in Wine's CPU-specific helpers. */
static inline float asm_sqrtf(float value) { return __builtin_sqrtf(value); }
static inline double asm_sqrt(double value) { return __builtin_sqrt(value); }

#endif
