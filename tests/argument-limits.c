/* SPDX-License-Identifier: Apache-2.0 */
#include "common/guest_abi.h"
uint32_t wani_main(void)
{
    wani_startup_block block;
    if (wani_startup_read(WANI_STARTUP_ARGUMENTS, 0, 0, &block)) return 1;
    return (block.count == WANI_MAX_ARGUMENTS ||
        (block.count == 2 && block.bytes == WANI_MAX_ARGUMENT_BYTES)) ? 0 : 2;
}
