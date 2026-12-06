/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <wani-sdk.h>

uint32_t wani_main(void)
{
    if (wani_initialize_guest() != 1 || !wani_guest_arguments()[0] ||
        wani_guest_arguments()[1]) return 1;
    SetLastError(0xfedcba98u);
    if (wani_initialize_guest() != 1 || GetLastError() != 0xfedcba98u) return 2;
    return 0;
}
