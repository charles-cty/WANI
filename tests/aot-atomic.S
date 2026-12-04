/* SPDX-License-Identifier: Apache-2.0 */
.text
.globl wani_main
.functype wani_main () -> (i32)

#ifdef __wasm64__
# define ADDRESS i64.const 0x300000000
# define OVERFLOW_BASE i64.const -4
#else
# define ADDRESS i32.const 0x40000000
# define OVERFLOW_BASE i32.const -4
#endif

wani_main:
    .functype wani_main () -> (i32)
#if defined(WANI_TEST_ATOMIC_OVERFLOW)
    OVERFLOW_BASE
    i32.const 1
# ifdef __wasm64__
    memory.atomic.notify 0x300000004
# else
    memory.atomic.notify 0x40000004
# endif
#elif defined(WANI_TEST_ATOMIC_MISALIGNED)
    ADDRESS
    i32.const 1
    memory.atomic.notify 2
#elif defined(WANI_TEST_ATOMIC_WAIT_UNSHARED)
    ADDRESS
    i32.const 37
    i64.const 0
    memory.atomic.wait32 0
#elif defined(WANI_TEST_ATOMIC_NOTIFY_UNSHARED)
    ADDRESS
    i32.const 1
    memory.atomic.notify 0
    i32.eqz
    i32.const 37
    i32.mul
#elif defined(WANI_TEST_ATOMIC_WAKE)
    ADDRESS
    i32.const 37
    i64.const 2000000000
    memory.atomic.wait32 0
    i32.eqz
    i32.const 37
    i32.mul
#else
    ADDRESS
    i32.const 5
    i32.atomic.rmw.add 0
    i32.const 37
    i32.eq

    ADDRESS
    i32.const 42
    i64.const 1000000
    memory.atomic.wait32 0
    i32.const 2
    i32.eq
    i32.and

    ADDRESS
    i64.const 0x10000002a
    i64.const 0
    memory.atomic.wait64 0
    i32.const 1
    i32.eq
    i32.and

    ADDRESS
    i32.const 3
    memory.atomic.notify 0
    i32.eqz
    i32.and
    i32.const 37
    i32.mul
#endif
    end_function
