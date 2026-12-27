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
RTL_CRITICAL_SECTION* wani_inheritance_lock(void);
NTSTATUS wani_inheritance_pack(BOOL all, const HANDLE* selected, SIZE_T count,
    const RTL_USER_PROCESS_PARAMETERS* parameters, unsigned char** data, ULONG* bytes);
void wani_crt_initialize(void);
void wani_crt_thread_detach(void);
void wani_crt_finish(void);
void wani_console_ready(void);
void wani_console_shutdown(void);
void wani_factory_close(uint32_t id);
void wani_factory_detach(void);
NTSTATUS wani_watch_key(HANDLE, HANDLE, void*, ULONG, BOOLEAN, unsigned);
DWORD wani_message_module(HMODULE module);
DWORD wani_image_message(HMODULE module, DWORD id, DWORD language, WCHAR* output, DWORD capacity);
DWORD wani_system_message(DWORD module, DWORD id, DWORD language, WCHAR* output, DWORD capacity);
DWORD wani_format_message_pe(DWORD flags, const void* source, DWORD id, DWORD language,
    void* output, DWORD capacity, uintptr_t arguments, unsigned bits, BOOL wide);
NTSTATUS wani_check_process_access(HANDLE process, ACCESS_MASK required);
NTSTATUS wani_query_information_token(HANDLE token, TOKEN_INFORMATION_CLASS kind,
    void* data, ULONG size, ULONG* returned, unsigned pointer_bytes);
NTSTATUS wani_named_root(const OBJECT_ATTRIBUTES*, BOOL);
NTSTATUS wani_open_named_section(HANDLE*, ACCESS_MASK, const OBJECT_ATTRIBUTES*, ULONG, BOOL, BOOL);
NTSTATUS wani_section_remember_path(HANDLE, HANDLE);
const WCHAR* wani_section_path(HANDLE);
NTSTATUS wani_image_snapshot(const void*, MEMORY_IMAGE_INFORMATION*, UNICODE_STRING*);
NTSTATUS wani_query_memory(HANDLE, const void*, MEMORY_INFORMATION_CLASS, void*, SIZE_T, void*, unsigned);
NTSTATUS wani_section_file_id(HANDLE file, uint32_t* id);
NTSTATUS WINAPI NtCopyFileChunk(HANDLE source, HANDLE destination, HANDLE event, IO_STATUS_BLOCK* io,
    ULONG length, LARGE_INTEGER* source_offset, LARGE_INTEGER* destination_offset,
    ULONG* source_key, ULONG* destination_key, ULONG flags);
LONG wani_process_base_priority(void);
uint64_t wani_pointer_transform(uint64_t value, unsigned bits, BOOL decode);
BOOL wani_heap_address32(BOOL enabled);
extern const ULONG_PTR wani_guest_affinity;
typedef enum {
    WANI_OBJECT_THREAD,
    WANI_OBJECT_SECTION,
    WANI_OBJECT_MUTANT,
    WANI_OBJECT_PIPE,
    WANI_OBJECT_DEBUG,
    WANI_OBJECT_CHILD_PROCESS,
    WANI_OBJECT_CHILD_THREAD,
    WANI_OBJECT_EVENT,
    WANI_OBJECT_SEMAPHORE,
    WANI_OBJECT_FACTORY,
    WANI_OBJECT_PORT,
    WANI_OBJECT_TIMER,
    WANI_OBJECT_PACKET,
    WANI_OBJECT_REGISTRY,
    WANI_OBJECT_TOKEN,
    WANI_OBJECT_ALPC,
    WANI_OBJECT_DEVICE
} WaniObjectType;
typedef NTSTATUS (*WaniObjectCreate)(const void* context, uint32_t* id);
NTSTATUS wani_create_object(WaniObjectType type, uint32_t subtype, ACCESS_MASK access, ULONG attributes,
    WaniObjectCreate create, const void* context, uint32_t* id, HANDLE* result);
NTSTATUS wani_object_info(HANDLE, WaniObjectType, ACCESS_MASK, uint32_t*, ACCESS_MASK*, uint32_t*);
NTSTATUS wani_object_id(HANDLE handle, WaniObjectType type, ACCESS_MASK required, uint32_t* id);
struct WaniApc* wani_io_apc(PIO_APC_ROUTINE, void*, IO_STATUS_BLOCK*);
void wani_apc_ready(struct WaniApc*);
void wani_apc_discard(struct WaniApc*);
BOOL wani_dispatch_apcs(void);
void wani_notify_waiters(void);
LONG wani_wait_epoch(void);
NTSTATUS wani_wait_change(LONG, const LARGE_INTEGER*);
NTSTATUS wani_queue_pe_apc(HANDLE, uint64_t, const uint64_t*, unsigned);
void wani_call_pe_apc(uint64_t, const uint64_t*, unsigned, BOOL);
NTSTATUS wani_apc_target(HANDLE, uint32_t*);
void wani_thread_detach(void);
void wani_apc_detach(void);
void wani_completion_detach(void);
BOOL wani_completion_pause(void);
void wani_completion_resume(BOOL* paused);
LARGE_INTEGER wani_deadline(const LARGE_INTEGER*);
NTSTATUS wani_wait_slice(LARGE_INTEGER);
void wani_abandon_thread_objects(uint32_t thread);
NTSTATUS wani_wait_target(HANDLE, uint32_t*);
NTSTATUS wani_event_wait_handle(HANDLE handle, const LARGE_INTEGER* timeout);
NTSTATUS wani_debug_close(uint32_t id);
BOOL wani_debug_exception(DWORD code, DWORD flags, DWORD count, const ULONG_PTR* arguments);
NTSTATUS wani_child_close(uint32_t id);
BOOL wani_is_child(HANDLE handle, BOOL thread);
NTSTATUS wani_child_query(HANDLE handle, BOOL thread, ACCESS_MASK access, wani_process_state* state);
NTSTATUS wani_child_resume(HANDLE handle, ULONG* previous);
NTSTATUS wani_child_wait(HANDLE handle, BOOL thread, const LARGE_INTEGER* timeout);
NTSTATUS wani_child_terminate(HANDLE handle, ULONG code);
BOOL wani_pipe_name(const UNICODE_STRING* name);
NTSTATUS wani_pipe_open(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG disposition, ULONG options);
NTSTATUS wani_registry_handle(HANDLE handle, uint32_t* id, ACCESS_MASK* access);
NTSTATUS wani_registry_close(uint32_t id);
NTSTATUS wani_alpc_close(uint32_t);
NTSTATUS wani_pipe_close(uint32_t id);
void wani_pipe_cancel(uint32_t id);
extern _Thread_local unsigned wani_pe_address_bits;
BOOL wani_io_cancelled(void);
NTSTATUS wani_pipe_transfer(uint32_t id, BOOL writing, void* buffer, ULONG bytes, ULONG_PTR* actual);
NTSTATUS wani_pipe_wait_name(void*, ULONG);
NTSTATUS wani_pipe_attribute(uint32_t, ULONG, void*, ULONG, void*, ULONG, ULONG_PTR*);
NTSTATUS wani_pipe_control(uint32_t id, ULONG code, void* output, ULONG bytes, ULONG_PTR* actual);
NTSTATUS wani_pipe_query(uint32_t id, FILE_INFORMATION_CLASS kind, void* output, ULONG bytes, ULONG_PTR* actual);
NTSTATUS wani_pipe_set(uint32_t id, FILE_INFORMATION_CLASS kind, const void* input, ULONG bytes);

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
    if (*section) RtlLeaveCriticalSection(*section);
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
