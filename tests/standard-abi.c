/* SPDX-License-Identifier: Apache-2.0 */
#include "common/guest_abi.h"
#include <stddef.h>

uint32_t wani_main(void)
{
    const uint32_t unsupported = 0xc00000bbu;
    const size_t initial = __builtin_wasm_memory_size(0);
    wani_vm_range range = {0, 65537};
    if (wani_vm_allocate(&range, 0x3000, 4) || range.address < initial * WANI_PAGE_BYTES ||
        range.bytes < 65537) return 1;
    unsigned char* data = (void*)(uintptr_t)range.address;
    if (data[0] || data[65536]) return 2;
    data[0] = 71;
    data[65536] = 93;
    uint64_t copied;
    if (wani_vm_transfer(data + 1, data, 65537, &copied) || copied != 65537 ||
        data[1] != 71 || data[65537] != 93) return 3;
    uint32_t previous = 17;
    if (wani_vm_protect(&range, 2, &previous) != unsupported || previous != 17) return 4;
    const size_t grown = __builtin_wasm_memory_size(0);
    range.bytes = 0;
    if (wani_vm_free(&range, 0x8000) || __builtin_wasm_memory_size(0) != grown) return 5;
    if (*(volatile unsigned char*)data != 71) return 6;
    wani_vm_range next = {0, 65537};
    if (wani_vm_allocate(&next, 0x3000, 4) || next.address != (uintptr_t)data || data[0] || data[65536]) return 7;
    if (__builtin_wasm_memory_grow(0, 1) != grown) return 8;
    wani_memory_usage usage;
    if (wani_get_memory_usage(&usage) || usage.committed_bytes != (grown + 1) * WANI_PAGE_BYTES ||
        usage.peak_bytes != usage.committed_bytes || usage.features != WANI_MEMORY_COUNTED_TRANSFER) return 9;
    return 0;
}
