/* SPDX-License-Identifier: Apache-2.0 */
.text
.globl wani_main
.functype wani_main () -> (i32)
wani_main:
    .functype wani_main () -> (i32)
    /* Raw Wasm keeps the source compiler out of the alias-ordering test. */
    i64.const 0x300000000
    i32.const 19
    i32.store8 0
    i64.const 0x300010000
    i32.load8_u 0
    i32.const 19
    i32.eq

    i64.const 0x300000000
    i32.const 71
    i32.store8 0
    i64.const 0x300010000
    i32.load8_u 0
    i32.const 71
    i32.eq
    i32.and

    i64.const 0x300010001
    i64.const 0x300000000
    i64.const 1
    memory.copy 0, 0
    i64.const 0x300000001
    i32.load8_u 0
    i32.const 71
    i32.eq
    i32.and
    i32.const 37
    i32.mul
    end_function
