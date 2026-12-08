/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_WINE_PLATFORM_H
#define WANI_WINE_PLATFORM_H
#include <stddef.h>
#include <stdarg.h>
#include <wchar.h>
#include <wctype.h>
#include "windef.h"
#include "winbase.h"
#include "winternl.h"
#include "common/guest_abi.h"
#include "wine-debug.h"
#include "version.h"
/* Discard Wine's Win9x paths when compiling the SDK's fixed NT contract. */
#define GetVersion() wani_guest_version
NTSTATUS WINAPI BaseGetNamedObjectDirectory(HANDLE*);
BOOL wani_heap_contains(const void*, size_t);
NTSTATUS wani_query_file_all(HANDLE, IO_STATUS_BLOCK*, FILE_ALL_INFORMATION*, ULONG*);
NTSTATUS wani_query_volume_attributes(HANDLE, void*, ULONG, void*, ULONG, NTSTATUS*);
NTSTATUS wani_activation_read_file(HANDLE file, void** data, SIZE_T* bytes);
#endif
