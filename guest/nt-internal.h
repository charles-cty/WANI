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

RTL_CRITICAL_SECTION* lock_handles(void);
unsigned free_handle_slot(void);
unsigned find_handle(HANDLE handle);
unsigned find_file_handle(HANDLE handle);
NTSTATUS open_local_handle(unsigned slot, USHORT kind, OBJECT_HANDLE_FLAG_INFORMATION flags,
    ACCESS_MASK access, HANDLE* result);
WaniAsync* async_state(const GuestHandle* entry);
void release_object(GuestObject* object);
void initialize_inherited_handles(void);
GuestStream* find_stream(HANDLE handle);
uint32_t stream_id(HANDLE handle);
int stream_slot(HANDLE handle);
BOOL path_separator(WCHAR value);
BOOL drive_exists(WCHAR letter);
NTSTATUS utf8_path(const UNICODE_STRING* source, char* output, uint32_t* size);
UNICODE_STRING skip_name(const UNICODE_STRING* name, USHORT bytes);
NTSTATUS split_guest_path(UNICODE_STRING name, GuestPath* path);
NTSTATUS query_file_object_name(unsigned slot, void* result, ULONG length, ULONG* required, BOOL normalized);
typedef struct SyncIo {
    struct SyncIo* next;
    IO_STATUS_BLOCK* io;
    DWORD thread;
    LONG cancelled;
} SyncIo;

void begin_io(SyncIo* item, IO_STATUS_BLOCK* io);
void end_io(SyncIo* item);
NTSTATUS read_input(uint32_t id, uint32_t encoding, void* buffer, uint32_t capacity,
    uint32_t* count, IO_STATUS_BLOCK* io);
/* Hold handles_lock while accessing a slot or changing a reference count. */
extern RTL_CRITICAL_SECTION handles_lock;
extern GuestHandle handles[4096];
extern RTL_USER_PROCESS_PARAMETERS process_parameters;
extern PEB process_environment;
extern IO_COUNTERS process_io;
extern const ULONG guest_disk_type;
extern uint32_t standard_input_kind;
extern uint32_t next_local_handle;
extern const ACCESS_MASK guest_process_rights;
extern WaniMutex standard_read_lock;
const void* namespace_object(USHORT kind);
GuestStream* standard_by_slot(int slot);
