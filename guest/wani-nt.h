/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_NT_H
#define WANI_NT_H

#include <stdarg.h>
#include "winternl.h"

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS WINAPI NtQuerySecurityAttributesToken(HANDLE, const UNICODE_STRING*, ULONG, void*, ULONG, ULONG*);

#ifdef __cplusplus
}
#endif
#endif
