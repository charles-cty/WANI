/* SPDX-License-Identifier: Apache-2.0 */
#ifdef __wasm64__
# define CONST i64.const
# define ADD i64.add
#else
# define CONST i32.const
# define ADD i32.add
#endif
.text
.globl wani_main
.functype wani_main () -> (i32)
wani_main:
    .functype wani_main () -> (i32)
#ifdef EMPTY_COPY_SOURCE
    CONST 0
#endif
    /* The ABI test target links exactly four initial Wasm pages. */
    CONST 262144
#ifdef EMPTY_BEYOND
    CONST 1
    ADD
#endif
#ifdef EMPTY_INIT
    i32.const 0
    i32.const 0
    /* The linker emits the retained payload as data segment zero. */
    memory.init 0, 0
#elif defined(EMPTY_FILL)
    i32.const 71
    CONST 0
    memory.fill 0
#else
# ifndef EMPTY_COPY_SOURCE
    CONST 0
# endif
    CONST 0
    memory.copy 0, 0
#endif
    i32.const 0
    end_function

#ifdef EMPTY_INIT
.section .rodata.payload,"",@
.globl payload
payload:
    .int8 37
    .size payload, 1
#endif
