/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "windef.h"
#include "ntstatus.h"
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING;
NTSTATUS RtlLargeIntegerToChar(const ULONGLONG*, ULONG, ULONG, PCHAR);
NTSTATUS RtlInt64ToUnicodeString(ULONGLONG, ULONG, UNICODE_STRING*);

