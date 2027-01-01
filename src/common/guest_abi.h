/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_ABI_H
#define WANI_ABI_H
#include <stdint.h>
#include "pal_binding.h"
#include "machine.h"

/* Internal interface shared by the guest runtime and worker. */
#define WANI_PAGE_BYTES 65536u
#define WANI_VM_PAGE_BYTES 4096u
#define WANI_VM_ALLOCATION_GRANULARITY 65536u
#define WANI_MAX_MEMORY_BYTES (256u * 1024u * 1024u)
#define WANI_MAX_PATH_BYTES 4096u
#define WANI_MAX_TRANSFER_BYTES 65536u
#define WANI_MAX_FILE_NAME_BYTES 65534u
#define WANI_MAX_ARGUMENT_BYTES 65536u
#define WANI_MAX_ARGUMENTS 1024u
#define WANI_MAX_ENVIRONMENT_BYTES 32767u
/* Broker-issued handles stay below the guest-local handle range. */
#define WANI_LOCAL_HANDLE_BASE UINT32_C(0x80000000)
#define WANI_SECTION_HANDLE_BASE UINT32_C(0xa0000000)
#define WANI_THREAD_HANDLE_BASE UINT32_C(0xc0000000)
#define WANI_PSEUDOHANDLE_BASE UINT32_C(0xfffffff0)
#define WANI_NAMESPACE_ROOT 0u
/* File attribute subset using NT bit values. */
#define WANI_FILE_ATTR_READONLY 0x0001u
#define WANI_FILE_ATTR_HIDDEN 0x0002u
#define WANI_FILE_ATTR_SYSTEM 0x0004u
#define WANI_FILE_ATTR_ARCHIVE 0x0020u
#define WANI_FILE_ATTR_NORMAL 0x0080u
#define WANI_FILE_ATTR_TEMPORARY 0x0100u
#define WANI_FILE_ATTR_SPARSE 0x0200u
#define WANI_CREATE_ATTRIBUTES (WANI_FILE_ATTR_READONLY | WANI_FILE_ATTR_HIDDEN | WANI_FILE_ATTR_SYSTEM | WANI_FILE_ATTR_ARCHIVE)
#define WANI_FILE_ATTRIBUTES (WANI_CREATE_ATTRIBUTES | WANI_FILE_ATTR_NORMAL | WANI_FILE_ATTR_TEMPORARY)
#define WANI_ACCESS_READ 1u
#define WANI_ACCESS_WRITE 2u
#define WANI_ACCESS_DELETE 4u
#define WANI_ACCESS_METADATA 8u
#define WANI_ACCESS_LIST 16u
#define WANI_ACCESS_WRITE_METADATA 32u
#define WANI_OBJECT_FILE 0u
#define WANI_OBJECT_DIRECTORY 1u
#define WANI_OBJECT_ANY 2u
#define WANI_DISPOSITION_OPEN 0u
#define WANI_DISPOSITION_CREATE 1u
#define WANI_DISPOSITION_OPEN_IF 2u
#define WANI_DISPOSITION_OVERWRITE_IF 3u
#define WANI_DISPOSITION_OVERWRITE 4u
#define WANI_SHARE_READ 1u
#define WANI_SHARE_WRITE 2u
#define WANI_SHARE_DELETE 4u
#define WANI_OPTION_DELETE_ON_CLOSE 1u
#define WANI_OPTION_APPEND 2u
#define WANI_OPTION_WRITE_THROUGH 4u
#define WANI_OPTION_SEQUENTIAL 8u
#define WANI_OPTION_RANDOM 16u
#define WANI_OPTION_ASYNC 32u
typedef struct wani_open_options {
    uint32_t access, disposition, type, attributes, sharing, flags;
} wani_open_options;
#define WANI_LOCK_SHARED 1u
#define WANI_LOCK_EXCLUSIVE 2u
#define WANI_UNLOCK 3u
#define WANI_FLUSH_FULL 0u
#define WANI_FLUSH_DATA_IN_MEMORY 1u
#define WANI_FLUSH_DATA_AND_METADATA_IN_MEMORY 2u
#define WANI_FLUSH_DATA_TO_STORAGE 3u
#define WANI_DIRECTORY_RESTART 1u
#define WANI_DIRECTORY_PEEK 2u
#define WANI_DIRECTORY_PEEK_NEXT 4u
#define WANI_DIRECTORY_FLAGS (WANI_DIRECTORY_RESTART | WANI_DIRECTORY_PEEK | WANI_DIRECTORY_PEEK_NEXT)
#define WANI_DIRECTORY_MAX_NAME_BYTES 510u

/* Each entry includes the header, a UTF-16 name, and zero padding to 8 bytes. */
typedef struct wani_directory_entry {
    int64_t creation_time, access_time, write_time, change_time;
    uint64_t size, allocation_size, index;
    uint8_t id[16];
    uint32_t attributes, reparse_tag;
    uint16_t name_bytes, short_name_bytes;
    uint16_t short_name[12];
    uint32_t reserved;
} wani_directory_entry;

static inline uint32_t wani_directory_entry_bytes(uint32_t name_bytes)
{
    return ((uint32_t)sizeof(wani_directory_entry) + name_bytes + 7u) & ~7u;
}
/* Space for the largest native source entry and the corresponding PAL entry. */
#define WANI_DIRECTORY_MIN_BATCH_BYTES 640u

#define WANI_CLOCK_REALTIME 1u
#define WANI_CLOCK_REALTIME_PRECISE 2u
#define WANI_CLOCK_MONOTONIC 3u
#define WANI_CLOCK_UPTIME 4u
#define WANI_CLOCK_ACTIVE_UPTIME 5u
#define WANI_CLOCK_ACTIVE_UPTIME_PRECISE 6u
#define WANI_CLOCK_ADJUSTMENT_STANDARD 1u
#define WANI_CLOCK_ADJUSTMENT_PRECISE 2u
#define WANI_CLOCK_ZONE_DYNAMIC 1u
#define WANI_CLOCK_ZONE_DISPLAY 2u
#define WANI_ZONE_ENUMERATE 1u
#define WANI_ZONE_CURRENT_YEAR_RULES 2u
#define WANI_ZONE_NAMED_YEAR_RULES 3u
#define WANI_ZONE_EFFECTIVE_YEARS 4u
#define WANI_CALENDAR_TO_UTC 1u
#define WANI_CALENDAR_DYNAMIC 2u
#define WANI_CALENDAR_EXPLICIT_ZONE 4u
#define WANI_CLOCK_WAIT_RELATIVE 1u
#define WANI_CLOCK_WAIT_UNTIL_UTC 2u
#define WANI_TIME_UTC_TO_LOCAL 1u
#define WANI_TIME_LOCAL_TO_UTC 2u
#define WANI_STREAM_DISK 1u
#define WANI_STREAM_CHARACTER 2u
#define WANI_STREAM_PIPE 3u
#define WANI_STREAM_BYTES 0u
#define WANI_TERMINAL_ANSI 1u
#define WANI_TERMINAL_UTF16 2u
#define WANI_TERMINAL_RECORDS_ANSI 3u
#define WANI_TERMINAL_RECORDS_UTF16 4u
#define WANI_TERMINAL_RECORD_BYTES 20u
#define WANI_TERMINAL_MODE 1u
#define WANI_TERMINAL_CODE_PAGE 2u
#define WANI_TERMINAL_SCREEN 4u
#define WANI_CONSOLE_READ 1u
#define WANI_CONSOLE_WRITE 2u
#define WANI_CONSOLE_TITLE_CURRENT 1u
#define WANI_CONSOLE_TITLE_ORIGINAL 2u
#define WANI_CONSOLE_TITLE_SET 3u
#define WANI_CONSOLE_TITLE_ANSI 0x100u
#define WANI_CONSOLE_TITLE_MAX_BYTES 65534u
#define WANI_PROCESS_DETACHED 2u
#define WANI_FILE_BASIC 1u
#define WANI_FILE_IDENTITY 2u
#define WANI_FILE_INDEX 3u
#define WANI_FILE_ALIGNMENT 4u
#define WANI_FILE_COMPRESSION 5u
#define WANI_FILE_SUMMARY 6u
#define WANI_FILE_SUMMARY_WITH_VOLUME 7u
#define WANI_FILE_STAT 8u
#define WANI_FILE_CASE_SENSITIVITY 9u
#define WANI_FILE_LINKS 12u
#define WANI_FILE_STANDARD 15u
#define WANI_FILE_POSITION 16u
#define WANI_FILE_CASE_SENSITIVE_DIRECTORY 1u
#define WANI_VOLUME_SERIAL 1u
#define WANI_VOLUME_FILESYSTEM 2u
#define WANI_VOLUME_SPACE 3u
#define WANI_VOLUME_SECTORS 6u
#define WANI_VOLUME_ATTRIBUTES 7u
#define WANI_VOLUME_WRITABLE 8u
#define WANI_VOLUME_DEVICE 9u
#define WANI_ANSI_TO_UTF16 1u
#define WANI_OEM_TO_UTF16 2u
#define WANI_UTF16_TO_ANSI 3u
#define WANI_UTF16_TO_OEM 4u
#define WANI_UTF8_TO_UTF16 5u
#define WANI_UTF16_TO_UTF8 6u
#define WANI_TEXT_STRICT 0x0100u
#define WANI_STATUS_SUCCESS UINT32_C(0x00000000)
#define WANI_STATUS_BUFFER_OVERFLOW UINT32_C(0x80000005)
#define WANI_STATUS_NAME_TOO_LONG UINT32_C(0xc0000106)
#define WANI_STATUS_END_OF_FILE UINT32_C(0xc0000011)
#define WANI_STATUS_INVALID_HANDLE UINT32_C(0xc0000008)
#define WANI_STATUS_INVALID_PARAMETER UINT32_C(0xc000000d)
#define WANI_STATUS_ACCESS_DENIED UINT32_C(0xc0000022)
#define WANI_STATUS_BUFFER_TOO_SMALL UINT32_C(0xc0000023)
#define WANI_STATUS_TOO_MANY_OPENED_FILES UINT32_C(0xc000011f)
#define WANI_STATUS_QUOTA_EXCEEDED UINT32_C(0xc0000044)
#define WANI_STATUS_NO_UNICODE_TRANSLATION UINT32_C(0xc0000717)
/* NTWIN32 facility for errors returned by a host Win32 service. */
#define WANI_STATUS_WIN32 UINT32_C(0xc0070000)

typedef struct wani_process_start {
    uint32_t size, flags, image_bytes, command_bytes, directory_bytes, environment_bytes, handle_bytes;
} wani_process_start;
/* Records are followed by counted UTF-16 names, padded to four bytes. */
typedef struct wani_inherited_record {
    uint32_t id, object, access, mode, flags, type, name_bytes, drive, priority;
} wani_inherited_record;
#define WANI_INHERITED_FILE 0u
#define WANI_INHERITED_DIRECTORY 1u
#define WANI_INHERITED_STREAM 2u
#define WANI_INHERITED_MUTANT 5u
#define WANI_INHERITED_EVENT 6u
#define WANI_INHERITED_PIPE 7u
#define WANI_INHERITED_SEMAPHORE 8u
#define WANI_INHERITED_DEVICE 9u
#define WANI_DEVICE_ASYNC 0x10000u
#define WANI_DEVICE_VOLUME_BASE 0x200u
#define WANI_INHERITED_STANDARD 0x80000000u
#define WANI_INHERITED_STANDARD_HANDLES 1u
typedef struct wani_inherited_handles {
    uint32_t size, flags, input, output, error, count;
} wani_inherited_handles;
typedef struct wani_process_created { uint32_t handle, process_id, thread_id; } wani_process_created;
typedef struct wani_process_state { uint32_t process_id, thread_id, exit_code, suspended, complete; } wani_process_state;
typedef struct wani_object_request { uint32_t operation, object, thread, flags, name_bytes; } wani_object_request;
typedef struct wani_object_state { uint32_t object, flags, count, abandoned; } wani_object_state;
#define WANI_MUTANT_CREATE 1u
#define WANI_MUTANT_OPEN 2u
#define WANI_MUTANT_QUERY 3u
#define WANI_MUTANT_RELEASE 4u
#define WANI_OBJECT_IMPORT 5u
#define WANI_OBJECT_CLOSE 6u
#define WANI_THREAD_DETACH 7u
#define WANI_EVENT_CREATE 8u
#define WANI_EVENT_OPEN 9u
#define WANI_EVENT_QUERY 10u
#define WANI_EVENT_SET 11u
#define WANI_EVENT_RESET 12u
#define WANI_SEMAPHORE_CREATE 14u
#define WANI_SEMAPHORE_OPEN 15u
#define WANI_SEMAPHORE_QUERY 16u
#define WANI_SEMAPHORE_RELEASE 17u
#define WANI_ALLOCATE_LUID 18u
#define WANI_CANCEL_INPUT 19u
#define WANI_PORT_CREATE 20u
#define WANI_PACKET_CREATE 21u
#define WANI_TIMER_CREATE 22u
#define WANI_PORT_POST 23u
/* Flags for asynchronous I/O. Reserve a slot before returning STATUS_PENDING. */
#define WANI_POST_RESERVE 1u
#define WANI_POST_COMMIT 2u
#define WANI_POST_RELEASE 3u
#define WANI_PORT_REMOVE 24u
#define WANI_PORT_QUERY 25u
#define WANI_PACKET_ASSOCIATE 26u
#define WANI_PACKET_CANCEL 27u
#define WANI_TIMER_SET 28u
#define WANI_TIMER_CANCEL 29u
#define WANI_SECTION_NAMED 30u
/* A target is an ID in a typed, process-local namespace. Host handles
 * never enter guest memory. A ready target represents an idle sync file. */
typedef struct wani_wait_target { uint32_t type, id; } wani_wait_target;
#define WANI_TARGET_OBJECT 1u
#define WANI_TARGET_THREAD 2u
#define WANI_TARGET_CHILD 3u
#define WANI_TARGET_IO 4u
#define WANI_TARGET_READY 5u
#define WANI_WAIT_ALL 1u
#define WANI_WAIT_ALERTABLE 2u
#define WANI_WAIT_INFINITE 4u
#define WANI_WAIT_MAX 64u
#define WANI_IO_BUSY 1u
#define WANI_IO_READY 2u
#define WANI_IO_DESTROY 3u
#define WANI_SECTION_NEW 1u
#define WANI_SECTION_OPENIF 2u
#define WANI_SECTION_INSENSITIVE 4u
#define WANI_SECTION_WRITABLE 8u
typedef struct wani_named_section { uint32_t bytes, access; } wani_named_section;
typedef struct wani_completion {
    uint64_t key, context, information;
    uint32_t status, packet;
} wani_completion;
typedef struct wani_timer_setting { int64_t due, period; } wani_timer_setting;
/* Return STATUS_PENDING to the SDK so a synchronous read can be cancelled. */
#define WANI_READ_POLL UINT32_C(0x80000000)
/* The create request has this prefix before the UTF-16 name. */
typedef struct wani_semaphore_counts { uint32_t initial, maximum; } wani_semaphore_counts;

typedef struct wani_pipe_request {
    uint32_t operation, object, thread, flags, access, sharing, maximum, inbound, outbound, length;
    uint64_t cursor;
} wani_pipe_request;
typedef struct wani_pipe_result { uint32_t object, flags, bytes, reserved; } wani_pipe_result;
#define WANI_PIPE_CREATE 1u
#define WANI_PIPE_OPEN 2u
#define WANI_PIPE_READ 3u
#define WANI_PIPE_WRITE 4u
#define WANI_PIPE_PEEK 5u
#define WANI_PIPE_LISTEN 6u
#define WANI_PIPE_DISCONNECT 7u
#define WANI_PIPE_QUERY 8u
#define WANI_PIPE_SET 9u
#define WANI_PIPE_CANCEL 10u
#define WANI_PIPE_CLOSE 11u
#define WANI_PIPE_ABORT_WRITE 12u
#define WANI_PIPE_WAIT 13u
#define WANI_PIPE_PEERS 14u
/* Family-local ports share the bounded pipe transport. Send only data bytes.
 * The broker supplies sender IDs and the receiver constructs its native header. */
#define WANI_ALPC_CREATE 32u
#define WANI_ALPC_CONNECT 33u
#define WANI_ALPC_ACCEPT 34u
#define WANI_ALPC_REJECT 35u
#define WANI_ALPC_SEND 36u
#define WANI_ALPC_RECEIVE 37u
#define WANI_ALPC_DISCONNECT 38u
#define WANI_ALPC_CLOSE 39u
#define WANI_ALPC_MAX_DATA 4096u
#define WANI_ALPC_REQUEST 1u
#define WANI_ALPC_REPLY 2u
#define WANI_ALPC_DATAGRAM 3u
#define WANI_ALPC_CONNECTION 10u
typedef struct wani_alpc_request {
    uint32_t operation, object, thread, type, name_bytes, message_id, maximum, reserved[5];
} wani_alpc_request;
typedef struct wani_alpc_message { uint32_t type, id, process, thread; } wani_alpc_message;
#define WANI_PIPE_MESSAGE 1u
#define WANI_PIPE_READ_MESSAGE 2u
#define WANI_PIPE_NOWAIT 4u

#ifdef __cplusplus
extern "C" {
#endif
/* Paths are counted UTF-8 guest paths. Results are written only on success, except
 * read also writes a zero byte count on end-of-file. Handles are session-local.
 * Pointers use the module's address width and identify managed guest mappings.
 * Transfer lengths, result counts and handles are 32-bit in both widths.
 */
#define WANI_IO_AT 0u
#define WANI_IO_SEQUENTIAL 1u
#define WANI_IO_APPEND 2u
/* An explicit offset also advances the shared synchronous file position. */
#define WANI_IO_AT_UPDATE 3u
#define WANI_QUERY_FILE 1u
#define WANI_QUERY_VOLUME 2u
#define WANI_QUERY_OBJECT 3u
#define WANI_OBJECT_KIND 1u
typedef struct wani_standard_handles { uint32_t input, output, error; } wani_standard_handles;

/* Open an absolute guest path from root 0, or a path relative to a directory handle. */
WANI_SERVICE("open") uint32_t wani_open(uint32_t directory, const char* path,
    uint32_t path_bytes, const wani_open_options* options, uint32_t* handle);
#define WANI_ASYNC_READ 1u
#define WANI_ASYNC_WRITE 2u
#define WANI_ASYNC_APPEND 3u
#define WANI_ASYNC_COLLECT 4u
#define WANI_ASYNC_CANCEL 5u
#define WANI_ASYNC_LIMIT 128u
#define WANI_ASYNC_WAKE 0u
#define WANI_ASYNC_WAIT 1u
#define WANI_ASYNC_WAIT_PIPE 2u
WANI_SERVICE("async_io") uint32_t wani_async_io(uint32_t operation, uint32_t handle,
    uint64_t offset, void* buffer, uint32_t length, uint32_t* result);
WANI_SERVICE("async_notify") uint32_t wani_async_notify(uint32_t operation);
WANI_SERVICE("io_read") uint32_t wani_io_read(uint32_t handle, uint32_t mode, uint64_t offset,
    void* buffer, uint32_t capacity, uint32_t* transferred);
WANI_SERVICE("io_write") uint32_t wani_io_write(uint32_t handle, uint32_t mode, uint64_t offset,
    const void* buffer, uint32_t length, uint32_t* transferred);
/* Copy between open files at explicit byte offsets. Success writes the byte count. */
WANI_SERVICE("file_copy_range") uint32_t wani_file_copy_range(uint32_t source, uint32_t destination,
    uint64_t source_offset, uint64_t destination_offset, uint32_t length, uint32_t* transferred);
WANI_SERVICE("close") uint32_t wani_close(uint32_t handle);
WANI_SERVICE("process_spawn") uint32_t wani_process_spawn(const void* request, uint32_t bytes,
    wani_process_created* result);
WANI_SERVICE("process_query") uint32_t wani_process_query(uint32_t handle, wani_process_state* result);
WANI_SERVICE("process_resume") uint32_t wani_process_resume(uint32_t handle, uint32_t* previous);
WANI_SERVICE("process_terminate") uint32_t wani_process_terminate(uint32_t handle, uint32_t code);
WANI_SERVICE("process_close") uint32_t wani_process_close(uint32_t handle);
WANI_SERVICE("io_duplicate") uint32_t wani_io_duplicate(uint32_t handle, uint32_t* new_handle);
/* Reopen the same ordinary file with independent state and explicit options. */
WANI_SERVICE("file_reopen") uint32_t wani_file_reopen(uint32_t handle, const wani_open_options* options, uint32_t* new_handle);
/* Fixed-width file metadata, with NT timestamps in 100 ns units since 1601. */
typedef struct wani_file_info {
    uint64_t size, allocation_size;
    int64_t creation_time, access_time, write_time, change_time;
    uint32_t attributes, links;
} wani_file_info;
typedef struct wani_file_standard {
    uint64_t allocation_size, size;
    uint32_t links;
    uint8_t delete_pending, directory, reserved[2];
} wani_file_standard;
/* Select namespace root 0 or a live directory handle with lookup access. */
WANI_SERVICE("path_info") uint32_t wani_get_path_info(uint32_t directory, uint32_t kind,
    const char* path, uint32_t path_bytes, void* info);
/* Opaque volume and file identities for an open object. Compare for equality. */
typedef struct wani_file_identity {
    uint64_t volume;
    uint8_t file[16];
} wani_file_identity;
/* Facts for an ordinary file or directory. The guest supplies its device view. */
typedef struct wani_file_stat {
    wani_file_info info;
    wani_file_identity identity;
    uint64_t index;
} wani_file_stat;
#define WANI_FILESYSTEM_SPARSE 1u
#define WANI_FILESYSTEM_READ_ONLY 2u
typedef struct wani_filesystem_info {
    uint32_t features, max_component_units;
    uint32_t attributes, name_bytes;
    uint16_t name[256];
} wani_filesystem_info;
/* Filesystem capacity and caller limits, in allocation units. */
typedef struct wani_volume_space {
    uint64_t total_units, available_units, caller_total_units, caller_available_units;
    uint32_t sectors_per_unit, bytes_per_sector;
} wani_volume_space;
/* Sector sizes and alignment offsets in bytes. Unknown offsets are UINT32_MAX.
 * Flags describe sector and partition alignment and storage capabilities. */
typedef struct wani_volume_sectors {
    uint32_t logical_bytes, atomic_bytes, performance_bytes, filesystem_atomic_bytes;
    uint32_t flags, sector_offset, partition_offset;
} wani_volume_sectors;
typedef struct wani_volume_device {
    uint32_t type, characteristics, drive_type;
} wani_volume_device;
/* The volume serial query is required. The filesystem query has its own status. */
typedef struct wani_volume_attributes {
    uint32_t serial, filesystem_status;
    wani_filesystem_info filesystem;
} wani_volume_attributes;
/* Counted UTF-16 name within the guest volume, including its mount prefix. */
WANI_SERVICE("file_name") uint32_t wani_get_file_name(uint32_t handle, void* buffer,
    uint32_t capacity, uint32_t* name_bytes);
/* The selected fields are returned on success. All other fields are zero. */
typedef struct wani_file_storage {
    uint64_t alignment_bytes;
    int64_t stored_size;
    uint16_t compression_format;
    uint8_t unit_shift, chunk_shift, cluster_shift;
    uint8_t reserved[3];
} wani_file_storage;
/* The optional volume query sets serial to zero on failure. */
typedef struct wani_file_summary {
    wani_file_info info;
    uint64_t index, alignment_bytes;
    uint32_t serial, reserved;
} wani_file_summary;
typedef struct wani_file_links {
    uint32_t accessible, total;
    uint8_t delete_pending, directory;
    uint16_t reserved;
} wani_file_links;
/* Query a live I/O object in the selected object, file or volume domain. */
WANI_SERVICE("io_query") uint32_t wani_io_query(uint32_t handle, uint32_t domain, uint32_t kind, void* result);
/* Zero leaves a field unchanged. Access and write accept -1 to suppress
 * automatic updates for this open file. */
typedef struct wani_file_basic_update {
    int64_t creation, access, write, change;
    uint32_t attributes, reserved;
} wani_file_basic_update;
WANI_SERVICE("file_set_basic") uint32_t wani_set_file_basic(uint32_t handle, const wani_file_basic_update* update);
#define WANI_DELETE_CLEAR 0u
#define WANI_DELETE_WHEN_UNUSED 1u
#define WANI_DELETE_ON_OPEN_RELEASE 2u
WANI_SERVICE("file_delete_pending") uint32_t wani_set_file_delete_pending(uint32_t handle, uint32_t mode);
#define WANI_RENAME_REPLACE UINT32_C(0x80000000)
WANI_SERVICE("file_rename") uint32_t wani_rename_file(uint32_t handle, const char* path, uint32_t length_and_flags);
WANI_SERVICE("resize") uint32_t wani_resize(uint32_t handle, uint64_t size);
WANI_SERVICE("file_allocate") uint32_t wani_file_allocate(uint32_t handle, uint64_t size);
WANI_SERVICE("io_seek") uint32_t wani_io_seek(uint32_t handle, uint64_t position);
/* Signed NT ticks. Zero polls unless INFINITE is set. WaitAny selects the
 * first ready index. WaitAll commits all acquisitions together. A zero count
 * is an alertable delay. USER_APC means the caller must drain its guest queue. */
WANI_SERVICE("objects_wait") uint32_t wani_objects_wait(const wani_wait_target* targets, uint32_t count,
    uint32_t flags, int64_t ticks, uint32_t thread);
WANI_SERVICE("objects_signal_wait") uint32_t wani_objects_signal_wait(const wani_wait_target* signal,
    const wani_wait_target* target, uint32_t flags, int64_t ticks, uint32_t thread);
/* Publish guest APC queue state and async file readiness to the local host. */
WANI_SERVICE("wait_alert") uint32_t wani_wait_alert(uint32_t thread, uint32_t pending);
WANI_SERVICE("wait_io") uint32_t wani_wait_io(uint32_t id, uint32_t action);
WANI_SERVICE("object_service") uint32_t wani_object_service(const void* request, uint32_t bytes, wani_object_state* result);
WANI_SERVICE("pipe_service") uint32_t wani_pipe_service(const void* request, uint32_t bytes,
    void* output, uint32_t capacity, wani_pipe_result* result);
WANI_SERVICE("file_set_sparse") uint32_t wani_file_set_sparse(uint32_t handle, uint32_t enabled);
/* Zero the half-open interval [begin, end) without extending the file. */
WANI_SERVICE("file_zero_range") uint32_t wani_file_zero_range(uint32_t handle, uint64_t begin, uint64_t end);
typedef struct wani_file_range {
    uint64_t offset, length;
} wani_file_range;
/* Return whole allocation ranges. A partial result reports BUFFER_OVERFLOW. */
WANI_SERVICE("file_allocated_ranges") uint32_t wani_file_allocated_ranges(uint32_t handle, uint64_t offset,
    uint64_t length, void* buffer, uint32_t capacity, uint32_t* bytes);
WANI_SERVICE("file_flush") uint32_t wani_file_flush(uint32_t handle, uint32_t mode);
/* Try to lock a byte range immediately, or release an exact range. */
WANI_SERVICE("file_lock") uint32_t wani_file_lock(uint32_t handle, uint64_t offset, uint64_t length, uint32_t mode);
/* Return complete directory entries. Capacity is between MIN_BATCH_BYTES and
 * MAX_TRANSFER_BYTES. A nonempty mask supplies a UTF-16 component filter.
 * PEEK reads from the start with an independent filter and preserves the
 * cursor. Duplicated handles share the cursor. Count is written after dispatch. */
WANI_SERVICE("directory_query") uint32_t wani_directory_query(uint32_t handle,
    uint32_t options, const uint16_t* mask, uint32_t mask_bytes,
    void* buffer, uint32_t capacity, uint32_t* transferred);
#define WANI_STARTUP_ARGUMENTS 1u
#define WANI_STARTUP_ENVIRONMENT 2u
#define WANI_STARTUP_NAMESPACE 3u
#define WANI_STARTUP_IO 4u
#define WANI_STARTUP_HANDLES 5u
#define WANI_STARTUP_CONSOLE 6u
#define WANI_STARTUP_MACHINE 7u
typedef struct wani_startup_block {
    uint32_t count, bytes;
} wani_startup_block;
/* Query or copy a NUL-separated UTF-8 block. Capacity zero requests its size.
 * The argument count includes argv[0]. The environment count is zero. */
WANI_SERVICE("startup_read") uint32_t wani_startup_read(uint32_t kind, char* buffer,
    uint32_t capacity, wani_startup_block* info);
/* Opaque identifier of the current guest process. */
static inline uint32_t wani_inherited_handle(uint32_t slot)
{
    wani_standard_handles handles;
    wani_startup_block block;
    if (slot > 2 || wani_startup_read(WANI_STARTUP_IO, (char*)&handles, sizeof(handles), &block)) return 0;
    return slot == 0 ? handles.input : slot == 1 ? handles.output : handles.error;
}
WANI_SERVICE("process_id") uint32_t wani_process_id(uint32_t* id);
/* Stop other guest execution while the calling thread runs final cleanup. */
WANI_SERVICE("process_exit_prepare") uint32_t wani_process_exit_prepare(void);
/* End the current guest with a 32-bit application exit code. */
#if defined(__cplusplus)
[[noreturn]]
#else
_Noreturn
#endif
WANI_SERVICE("process_exit") void wani_process_exit(uint32_t code);
/* Creation time since 1601 UTC and cumulative CPU durations, in 100 ns units. */
typedef struct wani_process_times {
    int64_t creation, kernel, user;
} wani_process_times;
WANI_SERVICE("process_times") uint32_t wani_get_process_times(wani_process_times* times);
typedef struct wani_process_cycles {
    uint64_t total, sample;
} wani_process_cycles;
WANI_SERVICE("process_cycles") uint32_t wani_get_process_cycles(wani_process_cycles* cycles);
#define WANI_MEMORY_NATIVE_ADDRESS 1u
#define WANI_MEMORY_PAGE_PROTECTION 2u
#define WANI_MEMORY_SECTION_VIEWS 4u
#define WANI_MEMORY_COUNTED_TRANSFER 8u
/* Commitment limits, current and peak charge, and memory features. */
typedef struct wani_memory_usage {
    uint32_t limit_bytes, committed_bytes, peak_bytes, features;
} wani_memory_usage;
WANI_SERVICE("memory_usage") uint32_t wani_get_memory_usage(wani_memory_usage* result);

/* VM records use the same layout for both guest address widths. */
typedef struct wani_vm_region {
    uint64_t base, allocation_base, bytes, allocation_bytes, committed_bytes;
    uint32_t allocation_protect, state, protect, type;
} wani_vm_region;
typedef struct wani_vm_range {
    uint64_t address, bytes;
} wani_vm_range;
#define WANI_VM_ADDRESS32 UINT32_C(0x80000000)
WANI_SERVICE("vm_allocate") uint32_t wani_vm_allocate(wani_vm_range* range, uint32_t type, uint32_t protect);
WANI_SERVICE("sdk_abi") uint32_t wani_package_sdk_abi(uint64_t* result);
WANI_SERVICE("vm_free") uint32_t wani_vm_free(wani_vm_range* range, uint32_t type);
/* Offer complete unused private pages for quota recovery. Commit before reuse. */
WANI_SERVICE("vm_offer") uint32_t wani_vm_offer(uintptr_t address, uintptr_t bytes);
WANI_SERVICE("vm_protect") uint32_t wani_vm_protect(wani_vm_range* range, uint32_t protect, uint32_t* previous);
/* Lock or unlock committed guest pages. The range receives the page-rounded bounds on success. */
WANI_SERVICE("vm_pin") uint32_t wani_vm_pin(wani_vm_range* range, uint32_t lock);
WANI_SERVICE("vm_reset") uint32_t wani_vm_reset(const wani_vm_range* range, uint32_t discard);
WANI_SERVICE("vm_query") uint32_t wani_vm_query(uintptr_t address, wani_vm_region* region);
WANI_SERVICE("vm_readable") uint32_t wani_vm_readable(const void* address, uintptr_t bytes);
/* Require the source range to be readable. Copy up to the writable prefix. */
WANI_SERVICE("vm_transfer") uint32_t wani_vm_transfer(void* destination, const void* source,
    uintptr_t bytes, uint64_t* copied);
/* File zero creates a page-file section. A nonzero file ID requests a read-only section. */
WANI_SERVICE("section_create") uint32_t wani_section_create(uint64_t bytes, uint32_t protect,
    uint32_t access, uint32_t file, uint32_t* id);
WANI_SERVICE("section_map") uint32_t wani_section_map(uint32_t id, wani_vm_range* range, uint64_t offset, uint32_t protect);
WANI_SERVICE("section_unmap") uint32_t wani_section_unmap(uintptr_t address);
WANI_SERVICE("section_close") uint32_t wani_section_close(uint32_t id);
typedef struct wani_section_info {
    uint64_t bytes;
    uint32_t file_backed, reserved;
} wani_section_info;
WANI_SERVICE("section_query") uint32_t wani_section_query(uint32_t id, wani_section_info* info);
/* Flush a range within one view. Zero bytes requests the remainder of the view. */
WANI_SERVICE("view_flush") uint32_t wani_view_flush(const void* address, uintptr_t bytes);

#define WANI_WAIT_WOKEN 0u
#define WANI_WAIT_MISMATCH 1u
#define WANI_WAIT_TIMED_OUT 2u
/* Compare the low bytes of expected with a naturally aligned 1-, 2-, 4- or
 * 8-byte word. A negative timeout waits indefinitely. Zero polls.
 * The comparison and enrollment are atomic with respect to wake. */
WANI_SERVICE("address_wait") uint32_t wani_address_wait(const volatile void* address,
    uint64_t expected, uint32_t bytes, int64_t timeout_ns, uint32_t* outcome);
/* Wake up to count waiters on this exact address in this process.
 * UINT32_MAX wakes all. The result is the number selected for wakeup. */
WANI_SERVICE("address_wake") uint32_t wani_address_wake(const void* address, uint32_t count, uint32_t* woken);

WANI_SERVICE("thread_spawn") uint32_t wani_thread_spawn(wani_thread_entry function, uintptr_t argument,
    uint32_t* thread_id);
WANI_SERVICE("thread_spawn_suspended") uint32_t wani_thread_spawn_suspended(wani_thread_entry function, uintptr_t argument,
    uint32_t* thread_id);
WANI_SERVICE("thread_resume") uint32_t wani_thread_resume(uint32_t thread_id, uint32_t* previous_count);
WANI_SERVICE("thread_join") uint32_t wani_thread_join(uint32_t thread_id, uint32_t* exit_code);
WANI_SERVICE("thread_id") uint32_t wani_thread_id(uint32_t* id);
/* Query or set a relative native thread priority in the range -2 through 2. */
WANI_SERVICE("thread_priority") uint32_t wani_thread_priority(uint32_t thread_id, uint32_t set, int32_t* priority);
/* Yield the calling worker thread's time slice without blocking. */
WANI_SERVICE("thread_yield") uint32_t wani_thread_yield(void);
/* Secondary thread stack addresses. The main thread receives zeroes. */
typedef struct {
    uint64_t reservation, limit, top;
} wani_stack_bounds;
WANI_SERVICE("thread_stack_bounds") void wani_thread_stack_bounds(wani_stack_bounds* bounds);
/* NT timeout ticks. With has_timeout zero the wait is indefinite. */
WANI_SERVICE("thread_wait") uint32_t wani_thread_wait(uint32_t thread_id, uint32_t has_timeout, int64_t ticks);
WANI_SERVICE("thread_close") uint32_t wani_thread_close(uint32_t thread_id);
WANI_SERVICE("thread_exit_code") uint32_t wani_thread_exit_code(uint32_t thread_id, uint32_t* exit_code);
WANI_SERVICE("thread_exit") void wani_thread_exit(uint32_t exit_code);

/* Start the session control dispatcher with reserved execution capacity.
 * The guest function selector uses the ordinary thread entry contract. */
WANI_SERVICE("event_start") uint32_t wani_event_start(wani_thread_entry function, uint32_t* thread_id);
/* Wait independently of broker RPC. Zero and one denote Ctrl+C and Ctrl+Break.
 * Shutdown wakes the waiter with STATUS_CANCELLED. */
WANI_SERVICE("event_wait") uint32_t wani_event_wait(uint32_t* event);
WANI_SERVICE("event_stop") uint32_t wani_event_stop(void);

/* Fill at most WANI_MAX_TRANSFER_BYTES with host-generated random bytes. */
WANI_SERVICE("random_bytes") uint32_t wani_random_bytes(void* buffer, uint32_t length);
/* Terminal text uses an I/O handle and an explicit ANSI or UTF-16 encoding. */
WANI_SERVICE("terminal_write") uint32_t wani_terminal_write(uint32_t handle, uint32_t encoding, const void* buffer,
    uint32_t length, uint32_t* transferred);
/* Reads use byte counts. Record modes carry pointer-free Windows INPUT_RECORD
 * layouts of WANI_TERMINAL_RECORD_BYTES, with ANSI or UTF-16 character fields.
 * A zero capacity validates the terminal without consuming input. */
WANI_SERVICE("terminal_read") uint32_t wani_terminal_read(uint32_t handle, uint32_t encoding, void* buffer, uint32_t capacity, uint32_t* transferred);
/* Terminal dimensions use character cells. */
typedef struct wani_terminal_extent {
    int16_t columns, rows;
} wani_terminal_extent;
typedef struct wani_terminal_screen {
    wani_terminal_extent buffer, cursor, max_window;
    int16_t left, top, right, bottom;
    uint16_t attributes, reserved;
} wani_terminal_screen;
WANI_SERVICE("terminal_query") uint32_t wani_terminal_query(uint32_t stream, uint32_t kind, void* result);
WANI_SERVICE("terminal_set_attributes") uint32_t wani_terminal_set_attributes(uint32_t stream, uint32_t attributes);
WANI_SERVICE("terminal_set_mode") uint32_t wani_terminal_set_mode(uint32_t stream, uint32_t mode);
typedef struct wani_console_title_result { uint32_t length, transferred; } wani_console_title_result;
WANI_SERVICE("console_title") uint32_t wani_console_title(uint32_t mode, void* buffer, uint32_t bytes,
    wani_console_title_result* result);
/* Realtime counts 100 ns ticks since 1601-01-01 UTC. Monotonic has an
 * unspecified origin and reports its fixed tick rate in ticks per second. */
typedef struct wani_clock_reading {
    int64_t ticks, ticks_per_second;
} wani_clock_reading;
WANI_SERVICE("clock_read") uint32_t wani_clock_read(uint32_t clock, wani_clock_reading* result);
WANI_SERVICE("system_info") uint32_t wani_system_info(uint32_t kind, uint32_t query,
    void* buffer, uint32_t capacity, uint32_t* required);
/* Relative duration or absolute UTC time since 1601, in 100 ns units. */
WANI_SERVICE("clock_wait") uint32_t wani_clock_wait(uint32_t mode, uint64_t ticks);
typedef struct wani_clock_adjustment {
    uint64_t adjustment_100ns, interval_100ns;
    uint32_t disabled, reserved;
} wani_clock_adjustment;
WANI_SERVICE("clock_adjustment") uint32_t wani_get_clock_adjustment(uint32_t precision, wani_clock_adjustment* result);
typedef struct wani_calendar_time {
    uint16_t year, month, weekday, day, hour, minute, second, millisecond;
} wani_calendar_time;
typedef struct wani_time_zone {
    int32_t bias_minutes;
    uint16_t standard_name[32];
    wani_calendar_time standard_date;
    int32_t standard_bias_minutes;
    uint16_t daylight_name[32];
    wani_calendar_time daylight_date;
    int32_t daylight_bias_minutes;
    uint16_t key_name[128];
    uint8_t dynamic_daylight_disabled, reserved[3];
    uint32_t active_rule;
} wani_time_zone;
/* Mode zero reads current system rules. DISPLAY requests localized names and the active rule. */
WANI_SERVICE("clock_zone") uint32_t wani_clock_zone(uint32_t mode, wani_time_zone* result);
typedef struct wani_zone_years {
    uint32_t first, last;
} wani_zone_years;
/* Query time zone catalog entries, annual rules, or effective years. */
WANI_SERVICE("clock_zone_lookup") uint32_t wani_clock_zone_lookup(uint32_t kind, uint32_t index_or_year,
    const wani_time_zone* zone, void* result);
/* Convert 100 ns ticks using the host's current local UTC offset. */
WANI_SERVICE("clock_convert") uint32_t wani_clock_convert(uint32_t direction, int64_t ticks, int64_t* result);
/* Convert a calendar date using the selected time zone's rules. */
WANI_SERVICE("clock_calendar") uint32_t wani_clock_calendar(uint32_t mode, const wani_calendar_time* time,
    const wani_time_zone* zone, wani_calendar_time* result);
/* Count bytes. A zero capacity queries the full size. Conversion writes only
 * complete characters that fit. Buffers may overlap. */
WANI_SERVICE("text_convert") uint32_t wani_text_convert(uint32_t direction, const void* source,
    uint32_t source_bytes, void* destination, uint32_t capacity, uint32_t* result_bytes);
/* Compare counted UTF-16 strings. Return -1, 0, or 1 through order. */
WANI_SERVICE("text_compare") uint32_t wani_text_compare(uint32_t ignore_case, const uint16_t* left,
    uint32_t left_units, const uint16_t* right, uint32_t right_units, int32_t* order);
/* Bounded NLS requests use the fixed-width records in text_service.h. */
WANI_SERVICE("text_service") uint32_t wani_text_service(const void* request, uint32_t bytes,
    void* output, uint32_t capacity, void* result);
#ifdef __cplusplus
}
#endif
#endif
