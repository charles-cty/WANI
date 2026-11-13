/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdint.h>
typedef int32_t NTSTATUS;
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xc0000005)

