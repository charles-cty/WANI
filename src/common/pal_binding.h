/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdint.h>

#define WANI_ABI_MODULE "wani_v6"
#if defined(__wasm__)
/* A Wasm function table index is 32 bits for both memory widths. */
typedef uint32_t wani_thread_entry;
#define WANI_SERVICE(name) __attribute__((import_module(WANI_ABI_MODULE), import_name(name)))
#else
typedef uintptr_t wani_thread_entry;
#define WANI_SERVICE(name)
#endif
