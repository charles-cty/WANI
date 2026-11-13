/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>

void* memcpy(void* destination, const void* source, size_t size)
{
    unsigned char* output = destination;
    const unsigned char* input = source;
    for (size_t index = 0; index < size; ++index) output[index] = input[index];
    return destination;
}

