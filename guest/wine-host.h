/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_WINE_HOST_H
#define WANI_WINE_HOST_H
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include "windef.h"
#include "winbase.h"
#include "winternl.h"
#include "winerror.h"
#include "ntstatus.h"
WCHAR* wani_command_line(void);
NTSTATUS wani_check_process_access(HANDLE process, ACCESS_MASK required);
static inline BOOL set_ntstatus(NTSTATUS status)
{
    if (status) SetLastError(RtlNtStatusToDosError(status));
    return status == 0;
}
#endif
