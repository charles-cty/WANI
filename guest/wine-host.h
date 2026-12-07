/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_WINE_HOST_H
#define WANI_WINE_HOST_H
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "windef.h"
#include "winbase.h"
#include "winternl.h"
#include "winerror.h"
#include "ntstatus.h"
#include "common/guest_abi.h"
#include "wani-sdk.h"
WCHAR* wani_command_line(void);
const WCHAR* wani_process_image_name(void);
WCHAR* file_name_AtoW(const char* name, BOOL allocate);
DWORD file_name_WtoA(const WCHAR* name, INT length, char* output, INT capacity);
void wani_initialize_process(void);
void wani_crt_initialize(void);
void wani_crt_thread_detach(void);
void wani_crt_finish(void);
NTSTATUS wani_check_process_access(HANDLE process, ACCESS_MASK required);
NTSTATUS wani_section_file_id(HANDLE file, uint32_t* id);
NTSTATUS WINAPI NtCopyFileChunk(HANDLE source, HANDLE destination, HANDLE event, IO_STATUS_BLOCK* io,
    ULONG length, LARGE_INTEGER* source_offset, LARGE_INTEGER* destination_offset,
    ULONG* source_key, ULONG* destination_key, ULONG flags);
LONG wani_process_base_priority(void);
extern const ULONG_PTR wani_guest_affinity;
typedef enum {
    WANI_OBJECT_THREAD,
    WANI_OBJECT_SECTION
} WaniObjectType;
typedef NTSTATUS (*WaniObjectCreate)(const void* context, uint32_t* id);
NTSTATUS wani_create_object(WaniObjectType type, uint32_t subtype, ACCESS_MASK access, ULONG attributes,
    WaniObjectCreate create, const void* context, uint32_t* id, HANDLE* result);
NTSTATUS wani_object_id(HANDLE handle, WaniObjectType type, ACCESS_MASK required, uint32_t* id);

typedef struct {
    LONG state;
} WaniMutex;

void wani_mutex_lock(WaniMutex* mutex);
void wani_mutex_unlock(WaniMutex* mutex);
static inline void wani_mutex_release(WaniMutex** mutex)
{
    wani_mutex_unlock(*mutex);
}

static inline void wani_critical_section_release(RTL_CRITICAL_SECTION** section)
{
    RtlLeaveCriticalSection(*section);
}

static inline void wani_peb_unlock(int* lock)
{
    (void)lock;
    RtlReleasePebLock();
}

static inline BOOL set_ntstatus(NTSTATUS status)
{
    if (status) SetLastError(RtlNtStatusToDosError(status));
    return status == 0;
}
#endif
