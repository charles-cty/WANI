/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_WINE_PLATFORM_H
#define WANI_WINE_PLATFORM_H
#include <stddef.h>
#include <stdarg.h>
#include "windef.h"
#include "winbase.h"
#include "winternl.h"
BOOL wani_heap_contains(const void*, size_t);
DWORD wani_discard_virtual_memory(void*, SIZE_T);
BOOL wani_get_volume_path(const WCHAR*, WCHAR*, DWORD);
NTSTATUS wani_query_file_all(HANDLE, IO_STATUS_BLOCK*, FILE_ALL_INFORMATION*, ULONG*);
NTSTATUS wani_query_path_stored_size(const WCHAR*, LARGE_INTEGER*);
NTSTATUS wani_query_volume_attributes(HANDLE, void*, ULONG, void*, ULONG, NTSTATUS*);
NTSTATUS wani_query_file_object_name(HANDLE, void*, ULONG, ULONG*, BOOL);
/* WINE normally gets these UTF-16 CRT declarations from its native toolchain.
 * WASI's wide-character library has a different ABI and is not linked here. */
size_t wcslen(const WCHAR*);
size_t wcsspn(const WCHAR*, const WCHAR*);
WCHAR* wcschr(const WCHAR*, WCHAR);
WCHAR* wcsrchr(const WCHAR*, WCHAR);
WCHAR* wcspbrk(const WCHAR*, const WCHAR*);
int wcsncmp(const WCHAR*, const WCHAR*, size_t);
int wcsnicmp(const WCHAR*, const WCHAR*, size_t);
int wcsicmp(const WCHAR*, const WCHAR*);
int swprintf(WCHAR*, size_t, const WCHAR*, ...);
WCHAR towupper(WCHAR);
/* The guest platform implements Windows NT 10 semantics. */
#define GetVersion() 0x00000a00u
#endif
