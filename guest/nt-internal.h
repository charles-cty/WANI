/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "async.h"
#include "device.h"
#include "consoleapi.h"
#include "realtimeapiset.h"
#include "wincon.h"
#include "winioctl.h"
#include <stdint.h>
#include "common/guest_abi.h"
#include "common/file_modes.h"

/* IDs remain monotonic across slot reuse. */
#define WANI_STDOUT_HANDLE ((HANDLE)(uintptr_t)(WANI_PSEUDOHANDLE_BASE + 0))
#define WANI_STDERR_HANDLE ((HANDLE)(uintptr_t)(WANI_PSEUDOHANDLE_BASE + 1))
#define WANI_STDIN_HANDLE ((HANDLE)(uintptr_t)(WANI_PSEUDOHANDLE_BASE + 2))

typedef struct DirectoryBatch {
    unsigned char* data;
    uint32_t capacity, used, cursor;
} DirectoryBatch;
typedef struct GuestOpenFile {
    uint32_t identity;
    PRIORITY_HINT io_priority;
    BOOL directory;
    BOOL delete_pending;
    ACCESS_MASK access;
    ULONG mode;
    WCHAR drive;
    ULONG name_bytes;
    unsigned references;
    WCHAR* name;
    DirectoryBatch listing;
    WaniAsync async;
    WCHAR initial_name[];
} GuestOpenFile;
typedef struct GuestObject {
    uint32_t id;
    WaniObjectType type;
    uint32_t subtype;
    unsigned references;
    union {
        void* state;
        struct GuestObject* next_thread;
    };
    unsigned handle_count;
    WaniAsync async;
} GuestObject;
typedef struct GuestStream GuestStream;
typedef struct GuestHandle {
    uint32_t id;
    GuestOpenFile* file;
    OBJECT_HANDLE_FLAG_INFORMATION flags;
    /* Local kinds are the DOS directory, its numbered drive links, and the guest process. */
    USHORT local_kind;
    ACCESS_MASK access;
    GuestObject* object;
    GuestStream* stream;
} GuestHandle;
enum { local_dos_directory = 0, local_named_directory = UINT16_MAX - 2, local_object = UINT16_MAX - 1, local_process = UINT16_MAX };
struct GuestStream {
    BOOL closed;
    OBJECT_HANDLE_FLAG_INFORMATION flags;
    uint32_t slot;
};
#define DOS_PATH_CAPACITY 4096u
typedef struct GuestPath {
    WCHAR drive;
    UNICODE_STRING relative;
} GuestPath;

RTL_CRITICAL_SECTION* wani_nt_lock_handles(void);
unsigned wani_nt_free_handle_slot(void);
unsigned wani_nt_find_handle(HANDLE handle);
unsigned wani_nt_find_file_handle(HANDLE handle);
NTSTATUS wani_nt_open_local_handle(unsigned slot, USHORT kind, OBJECT_HANDLE_FLAG_INFORMATION flags,
    ACCESS_MASK access, HANDLE* result);
WaniAsync* wani_nt_async_state(const GuestHandle* entry);
void wani_nt_release_object(GuestObject* object);
void wani_nt_initialize_inherited_handles(void);
GuestStream* wani_nt_find_stream(HANDLE handle);
uint32_t wani_nt_stream_id(HANDLE handle);
int wani_nt_stream_slot(HANDLE handle);
BOOL wani_nt_path_separator(WCHAR value);
BOOL wani_nt_drive_exists(WCHAR letter);
NTSTATUS wani_nt_utf8_path(const UNICODE_STRING* source, char* output, uint32_t* size);
UNICODE_STRING wani_nt_skip_name(const UNICODE_STRING* name, USHORT bytes);
NTSTATUS wani_nt_split_guest_path(UNICODE_STRING name, GuestPath* path);
NTSTATUS wani_query_volume_device(HANDLE handle, wani_volume_device* result);
NTSTATUS wani_nt_query_file_object_name(unsigned slot, void* result, ULONG length, ULONG* required, BOOL normalized);
typedef struct SyncIo {
    struct SyncIo* next;
    IO_STATUS_BLOCK* io;
    DWORD thread;
    LONG cancelled;
} SyncIo;

void wani_nt_begin_io(SyncIo* item, IO_STATUS_BLOCK* io);
void wani_nt_end_io(SyncIo* item);
NTSTATUS wani_nt_read_input(uint32_t id, uint32_t encoding, void* buffer, uint32_t capacity,
    uint32_t* count, IO_STATUS_BLOCK* io);
/* Hold wani_nt_handles_lock while accessing a slot or changing a reference count. */
extern RTL_CRITICAL_SECTION wani_nt_handles_lock;
extern GuestHandle wani_nt_handles[4096];
extern RTL_USER_PROCESS_PARAMETERS wani_nt_process_parameters;
extern PEB wani_nt_process_environment;
extern IO_COUNTERS wani_nt_process_io;
extern const ULONG wani_nt_guest_disk_type;
extern uint32_t wani_nt_standard_input_kind;
extern uint32_t wani_nt_next_local_handle;
extern const ACCESS_MASK wani_nt_guest_process_rights;
extern WaniMutex wani_nt_standard_read_lock;
const void* wani_nt_namespace_object(USHORT kind);
GuestStream* wani_nt_standard_by_slot(int slot);
