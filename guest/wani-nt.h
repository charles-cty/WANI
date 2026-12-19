/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_NT_H
#define WANI_NT_H

#include <stdarg.h>
#include "winternl.h"

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS WINAPI NtQuerySecurityAttributesToken(HANDLE, const UNICODE_STRING*, ULONG, void*, ULONG, ULONG*);
NTSTATUS WINAPI NtGetMUIRegistryInfo(ULONG, ULONG*, void*);
NTSTATUS WINAPI NtIsUILanguageComitted(void);
NTSTATUS WINAPI NtApphelpCacheControl(ULONG, void*);
NTSTATUS WINAPI NtManageHotPatch(ULONG, void*, ULONG, ULONG*);
NTSTATUS WINAPI NtManagePartition(HANDLE, HANDLE, ULONG, void*, ULONG);

typedef struct _WANI_WNF_STATE_NAME {
    ULONG Data[2];
} WANI_WNF_STATE_NAME;

NTSTATUS WINAPI NtCreateWnfStateName(WANI_WNF_STATE_NAME*, ULONG, ULONG, BOOLEAN, const GUID*, ULONG, PSECURITY_DESCRIPTOR);
NTSTATUS WINAPI NtDeleteWnfStateName(const WANI_WNF_STATE_NAME*);
NTSTATUS WINAPI NtQueryWnfStateData(const WANI_WNF_STATE_NAME*, const GUID*, const void*, ULONG*, void*, ULONG*);
NTSTATUS WINAPI NtSetWnfProcessNotificationEvent(HANDLE);
NTSTATUS WINAPI NtSubscribeWnfStateChange(const WANI_WNF_STATE_NAME*, ULONG, ULONG, ULONGLONG*);
NTSTATUS WINAPI NtUnsubscribeWnfStateChange(const WANI_WNF_STATE_NAME*);
NTSTATUS WINAPI NtUpdateWnfStateData(const WANI_WNF_STATE_NAME*, const void*, ULONG, const GUID*, const void*, ULONG, ULONG);

#ifdef __cplusplus
}
#endif
#endif
