/* SPDX-License-Identifier: Apache-2.0 */
/* Compile adapter for the isolated WINE integer experiment, not a Windows SDK. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#define WINAPI
typedef int64_t LONGLONG;
typedef uint64_t ULONGLONG;
typedef int32_t LONG;
typedef uint32_t ULONG;
typedef int INT;
typedef unsigned int UINT;
typedef char CHAR;
typedef char* PCHAR;
typedef uint16_t WCHAR;
typedef WCHAR* PWCHAR;
void* memcpy(void* destination, const void* source, size_t length);

