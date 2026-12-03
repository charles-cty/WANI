// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>

int wani_main(void)
{
#ifdef WANI_TEST_AOT_FUEL
    for (;;) __asm__ volatile ("" ::: "memory");
#else
    const uintptr_t address = sizeof(uintptr_t) == 4 ? (uintptr_t)UINT32_C(0x40000000) : (uintptr_t)UINT64_C(0x300000000);
    return *(volatile const unsigned char*)address;
#endif
}
