/* SPDX-License-Identifier: Apache-2.0 */
#include "common/guest_abi.h"

static uint32_t state = 1;

uint32_t wani_thread_start(uint32_t function, uintptr_t argument)
{
    volatile uint32_t local = function;
    if (function != 89 || wani_thread_id() < 2 || (uintptr_t)&local == argument) return 11;
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != 37) return 12;
    __atomic_store_n(&state, 53, __ATOMIC_RELEASE);
    __builtin_wasm_memory_atomic_notify((int*)&state, 1);
    return local;
}

int wani_main(void)
{
    uint32_t id, code;
    volatile uint32_t local = 110;
    if (wani_thread_id() != 1 || state != 1) return 1;
    __atomic_store_n(&state, 37, __ATOMIC_RELEASE);
    if (wani_thread_spawn(89, (uintptr_t)&local, &id) || id < 2) return 2;
    if (__builtin_wasm_memory_atomic_wait32((int*)&state, 37, 2000000000) == 2) return 3;
    if (wani_thread_join(id, &code) || code != 89 || state != 53 || local != 110) return 4;
    if (wani_thread_join(id, &code) != WANI_STATUS_INVALID_HANDLE) return 5;
    return 37;
}
