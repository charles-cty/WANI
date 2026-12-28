/* SPDX-License-Identifier: Apache-2.0 */
#include "crt-domain.h"
#include <float.h>

#ifdef _WIN64
#define WANI_FLOAT_ADDRESS_BITS 64
#else
#define WANI_FLOAT_ADDRESS_BITS 32
#endif

static _Thread_local wani_crt_float_state thread_state = {
    0x27f, 0, 0x1f80, WANI_FLOAT_ADDRESS_BITS
};
static _Thread_local wani_crt_float_state* selected_state;

static wani_crt_float_state* current_state(void)
{
    return selected_state ? selected_state : &thread_state;
}

wani_crt_float_state* wani_crt_float_select(wani_crt_float_state* state)
{
    wani_crt_float_state* previous = selected_state;
    selected_state = state;
    return previous;
}

int wani_crt_float_is32(void) { return current_state()->address_bits == 32; }

void wani_crt_float_reset(void)
{
    wani_crt_float_state* state = current_state();
    if (wani_crt_float_is32()) {
        state->x87_control = 0x27f;
        state->x87_status = 0;
    }
    state->mxcsr = 0x1f80;
#ifdef WANI_NATIVE_PE
    if (!selected_state) __builtin_ia32_ldmxcsr(state->mxcsr);
#endif
}

/* Windows CRT exception flags have a different order from x87 and MXCSR. */
static const unsigned exception_flags[6] = { _EM_INVALID, _EM_DENORMAL,
    _EM_ZERODIVIDE, _EM_OVERFLOW,
    _EM_UNDERFLOW, _EM_INEXACT };

static unsigned decode_exceptions(unsigned raw)
{
    unsigned flags = 0;
    for (unsigned index = 0; index < 6; ++index)
        if (raw & (1u << index))
            flags |= exception_flags[index];
    return flags;
}

static unsigned encode_exceptions(unsigned flags)
{
    unsigned raw = 0;
    for (unsigned index = 0; index < 6; ++index)
        if (flags & exception_flags[index])
            raw |= 1u << index;
    return raw;
}

void wani_crt_setfp(int sse, unsigned* control, unsigned control_mask,
    unsigned* status, unsigned status_mask)
{
    wani_crt_float_state* state = current_state();
#ifdef WANI_NATIVE_PE
    if (sse && !selected_state) state->mxcsr = __builtin_ia32_stmxcsr();
#endif
    unsigned raw = sse ? state->mxcsr : state->x87_control;
    if (control) {
        unsigned flags = decode_exceptions(sse ? raw >> 7 : raw);
        flags |= ((raw >> (sse ? 13 : 10)) & 3) << 8;
        if (sse) {
            switch (raw & 0x8040) {
            case 0x8040:
                flags |= _DN_FLUSH;
                break;
            case 0x0040:
                flags |= _DN_FLUSH_OPERANDS_SAVE_RESULTS;
                break;
            case 0x8000:
                flags |= _DN_SAVE_OPERANDS_FLUSH_RESULTS;
                break;
            }
            control_mask &= _MCW_EM | _MCW_RC | _MCW_DN;
        } else {
            if ((raw & 0x300) == 0)
                flags |= _PC_24;
            if ((raw & 0x300) == 0x200)
                flags |= _PC_53;
            if (raw & 0x1000)
                flags |= _IC_AFFINE;
            control_mask &= _MCW_EM | _MCW_RC | _MCW_PC | _MCW_IC;
        }
        *control = (flags & ~control_mask) | (*control & control_mask);
        /* Windows maps the combined precision encoding to 24-bit precision. */
        if (!sse && (*control & _MCW_PC) == _MCW_PC)
            *control = (*control & ~_MCW_PC) | _PC_24;
        if (sse) {
            raw &= ~0xffc0u;
            raw |= encode_exceptions(*control) << 7;
            raw |= (*control & _MCW_RC) << 5;
            switch (*control & _MCW_DN) {
            case _DN_FLUSH:
                raw |= 0x8040;
                break;
            case _DN_FLUSH_OPERANDS_SAVE_RESULTS:
                raw |= 0x0040;
                break;
            case _DN_SAVE_OPERANDS_FLUSH_RESULTS:
                raw |= 0x8000;
                break;
            }
        } else {
            raw &= ~0x1f3fu;
            raw |= encode_exceptions(*control);
            raw |= (*control & _MCW_RC) << 2;
            switch (*control & _MCW_PC) {
            case _PC_64:
                raw |= 0x300;
                break;
            case _PC_53:
                raw |= 0x200;
                break;
            }
            if (*control & _IC_AFFINE)
                raw |= 0x1000;
        }
    }
    if (status) {
        unsigned old_raw = sse ? raw : state->x87_status;
        unsigned old_flags = decode_exceptions(old_raw);
        status_mask &= _MCW_EM;
        unsigned flags = (old_flags & ~status_mask) | (*status & status_mask);
        old_raw = (old_raw & ~0x3fu) | encode_exceptions(flags);
        *status = old_flags;
        if (sse)
            raw = old_raw;
        else
            state->x87_status = old_raw;
    }
    if (sse) {
        state->mxcsr = raw;
#ifdef WANI_NATIVE_PE
        if (!selected_state) __builtin_ia32_ldmxcsr(raw);
#endif
    } else
        state->x87_control = raw;
}
