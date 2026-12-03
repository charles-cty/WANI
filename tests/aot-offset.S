/* SPDX-License-Identifier: Apache-2.0 */
.text
.globl wani_main
.functype wani_main () -> (i32)
wani_main:
    .functype wani_main () -> (i32)
#ifdef __wasm64__
    i64.const -1
    i32.load8_u 0x300000001
#else
    i32.const -1
    i32.load8_u 0x40000001
#endif
    end_function
