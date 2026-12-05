/* SPDX-License-Identifier: Apache-2.0 */
.text
.globl wani_main
.functype wani_main () -> (i32)
wani_main:
    .functype wani_main () -> (i32)
    i32.const 0
    i32.const 37
    i32.store8 0
    i32.const 0
    i32.load8_u 0
    i32.const 37
    i32.ne
    end_function
