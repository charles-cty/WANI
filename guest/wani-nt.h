/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_NT_H
#define WANI_NT_H

#include <stdarg.h>
#include "winternl.h"

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS WINAPI NtQueryDirectoryFileEx(HANDLE, HANDLE, PIO_APC_ROUTINE, void*, IO_STATUS_BLOCK*,
    void*, ULONG, FILE_INFORMATION_CLASS, ULONG, UNICODE_STRING*);

typedef struct {
    ALPC_PORT_MESSAGE* AlpcSendMessage;
    HANDLE AlpcSendMessagePort;
    ULONG AlpcSendMessageFlags;
    ULONG Flags;
} WANI_WORKER_FACTORY_DEFERRED_WORK;

NTSTATUS WINAPI NtCreateWorkerFactory(HANDLE*, ACCESS_MASK, OBJECT_ATTRIBUTES*, HANDLE, HANDLE,
    PRTL_THREAD_START_ROUTINE, void*, ULONG, SIZE_T, SIZE_T);
NTSTATUS WINAPI NtSetInformationWorkerFactory(HANDLE, ULONG, void*, ULONG);
NTSTATUS WINAPI NtReleaseWorkerFactoryWorker(HANDLE);
NTSTATUS WINAPI NtWaitForWorkViaWorkerFactory(HANDLE, FILE_IO_COMPLETION_INFORMATION*, ULONG, ULONG*, void*);

NTSTATUS WINAPI NtCreateTimer2(HANDLE*, void*, void*, ULONG, ACCESS_MASK);
NTSTATUS WINAPI NtSetTimer2(HANDLE, const LARGE_INTEGER*, const LARGE_INTEGER*, const void*);
NTSTATUS WINAPI NtCancelTimer2(HANDLE, const void*);
NTSTATUS WINAPI NtCreateWaitCompletionPacket(HANDLE*, ACCESS_MASK, OBJECT_ATTRIBUTES*);
NTSTATUS WINAPI NtAssociateWaitCompletionPacket(HANDLE, HANDLE, HANDLE, void*, void*, NTSTATUS, ULONG_PTR, BOOLEAN*);
NTSTATUS WINAPI NtCancelWaitCompletionPacket(HANDLE, BOOLEAN);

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
