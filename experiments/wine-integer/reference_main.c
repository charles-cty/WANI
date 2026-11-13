/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
uint32_t run_tests(void);

int main(void)
{
    const uint32_t result = run_tests();
    printf("Native WINE failed check: %u\n", result);
    return result == 0 ? 0 : 1;
}
