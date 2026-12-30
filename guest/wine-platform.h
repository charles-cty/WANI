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
/* WANI always implements Windows NT. Keep bit 31 clear on a const wrapper so
 * Wine's Win9x branches (and their GetProcAddress references) optimize away. */
WINBASEAPI DWORD WINAPI GetVersion(void) __attribute__((const));
#define GetVersion() (GetVersion() & 0x7fffffffu)
NTSTATUS WINAPI BaseGetNamedObjectDirectory(HANDLE*);
BOOL wani_heap_contains(const void*, size_t);
NTSTATUS wani_query_file_all(HANDLE, IO_STATUS_BLOCK*, FILE_ALL_INFORMATION*, ULONG*);
NTSTATUS wani_query_volume_attributes(HANDLE, void*, ULONG, void*, ULONG, NTSTATUS*);
NTSTATUS wani_activation_read_file(HANDLE file, void** data, SIZE_T* bytes);
#endif
