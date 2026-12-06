/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_SDK_H
#define WANI_SDK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Call once from the main guest thread before Win32 SDK calls. Repeated calls
 * return the saved argument count and preserve process state and last error. */
uint32_t wani_initialize_guest(void);

/* The array and strings remain valid for the lifetime of the guest instance.
 * Call wani_initialize_guest before reading this array. */
char** wani_guest_arguments(void);

#ifdef __cplusplus
}
#endif
#endif
