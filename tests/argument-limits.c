/* SPDX-License-Identifier: Apache-2.0 */
#include "common/guest_abi.h"
uint32_t wani_main(void)
{
    uint32_t count = 0, bytes = 0;
    if (wani_arguments_size(&count, &bytes)) return 1;
    return (count == WANI_MAX_ARGUMENTS || (count == 2 && bytes == WANI_MAX_ARGUMENT_BYTES)) ? 0 : 2;
}
