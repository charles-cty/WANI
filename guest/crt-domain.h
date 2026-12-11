/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_CRT_DOMAIN_H
#define WANI_CRT_DOMAIN_H
#include <stdint.h>

enum wani_crt_domain {
    WANI_CRT_SHARED = 0,
    WANI_CRT_APPLICATION = 1,
    WANI_CRT_SYSTEM = 2,
    WANI_CRT_MSVCRT = 3,
    WANI_CRT_DOMAIN_COUNT = 4
};
uint32_t wani_crt_current_domain(void);
uint32_t wani_crt_select_domain(uint32_t domain);
void* wani_crt_thread_data_get(void);
int wani_crt_thread_data_set(void* value);
uintptr_t wani_crt_thread_data_bytes(void);

/* Raw guest hardware state is shared by all CRT domains on one thread. */
typedef struct wani_crt_float_state {
    uint32_t x87_control;
    uint32_t x87_status;
    uint32_t mxcsr;
    uint32_t address_bits;
} wani_crt_float_state;
wani_crt_float_state* wani_crt_float_select(wani_crt_float_state* state);
int wani_crt_float_is32(void);
void wani_crt_float_reset(void);
void wani_crt_setfp(int sse, unsigned* control, unsigned control_mask,
    unsigned* status, unsigned status_mask);
#endif
