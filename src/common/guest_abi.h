/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_ABI_H
#define WANI_ABI_H
#include <stdint.h>

/* Internal interface shared by the guest runtime and worker. */
#define WANI_ABI_MODULE "wani_v3"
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
#define WANI_INPUT_DIRECTORY 1u
#define WANI_OUTPUT_DIRECTORY 2u
/* Read-only disk stdin capability for read and section_create. */
#define WANI_DISK_STDIN UINT32_MAX
#define WANI_OPEN_READ 1u
#define WANI_CREATE_NEW 2u
#define WANI_OPEN_DIRECTORY 3u
#define WANI_OPEN_METADATA 4u
#define WANI_CREATE_DIRECTORY 5u
#define WANI_OPEN_DIRECTORY_METADATA 6u
#define WANI_CREATE_READ_WRITE 7u
#define WANI_OPEN_DELETE_FILE 8u
#define WANI_OPEN_DELETE_DIRECTORY 9u
#define WANI_OPEN_DELETE_PATH 10u
#define WANI_OPEN_EXISTING_OUTPUT 0x10000000u
#define WANI_OPEN_OR_CREATE_OUTPUT 0x20000000u
#define WANI_OVERWRITE_OUTPUT 0x30000000u
#define WANI_TRUNCATE_OUTPUT 0x40000000u
#define WANI_OUTPUT_DISPOSITION_MASK 0x70000000u
/* Output opens with an explicit disposition set this bit when they create a file. */
#define WANI_OUTPUT_CREATED WANI_LOCAL_HANDLE_BASE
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
/* Optional bits for exclusive creation of a new output file. */
#define WANI_CREATE_DELETE_ON_CLOSE 0x0100u
#define WANI_CREATE_NO_SHARING 0x0200u
#define WANI_CREATE_TEMPORARY 0x0400u
#define WANI_CREATE_DELETE_ACCESS 0x8000u
#define WANI_CREATE_APPEND_ONLY 0x08000000u
#define WANI_CREATE_ATTR_SHIFT 16u
#define WANI_CREATE_FLAGS (WANI_CREATE_DELETE_ON_CLOSE | WANI_CREATE_NO_SHARING | WANI_CREATE_TEMPORARY | WANI_CREATE_DELETE_ACCESS | \
    WANI_CREATE_APPEND_ONLY | (WANI_CREATE_ATTRIBUTES << WANI_CREATE_ATTR_SHIFT))
/* Optional explicit sharing mask for existing ordinary files. */
#define WANI_OPEN_SHARING 0x0800u
#define WANI_OPEN_SHARE_READ 0x1000u
#define WANI_OPEN_SHARE_WRITE 0x2000u
#define WANI_OPEN_SHARE_DELETE 0x4000u
#define WANI_OPEN_SHARE_FLAGS (WANI_OPEN_SHARING | WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE | WANI_OPEN_SHARE_DELETE)
#define WANI_OPEN_WRITE_THROUGH 0x01000000u
#define WANI_OPEN_SEQUENTIAL 0x02000000u
#define WANI_OPEN_RANDOM 0x04000000u
#define WANI_OPEN_IO_FLAGS (WANI_OPEN_WRITE_THROUGH | WANI_OPEN_SEQUENTIAL | WANI_OPEN_RANDOM)
#define WANI_OPEN_FLAGS (WANI_CREATE_FLAGS | WANI_OPEN_SHARE_FLAGS | WANI_OPEN_IO_FLAGS | WANI_OUTPUT_DISPOSITION_MASK)
#define WANI_LOCK_SHARED 1u
#define WANI_LOCK_EXCLUSIVE 2u
#define WANI_UNLOCK 3u
#define WANI_FLUSH_DATA_IN_MEMORY 1u
#define WANI_FLUSH_DATA_AND_METADATA_IN_MEMORY 2u
#define WANI_FLUSH_DATA_TO_STORAGE 3u
#define WANI_DIRECTORY_SINGLE 1u
#define WANI_DIRECTORY_RESTART 2u
#define WANI_DIRECTORY_MASK 4u
#define WANI_DIRECTORY_PEEK 8u
#define WANI_DIRECTORY_FLAGS (WANI_DIRECTORY_SINGLE | WANI_DIRECTORY_RESTART | WANI_DIRECTORY_MASK | WANI_DIRECTORY_PEEK)

/* Directory record selectors use FILE_INFORMATION_CLASS values. */
static inline int wani_directory_class_supported(uint32_t kind)
{
    switch (kind) {
    case 1: case 2: case 3: case 12: /* Directory, full, both, and names. */
    case 37: case 38: /* 64-bit ID with and without the short name. */
    case 60: case 63: /* Extended 128-bit ID. */
    case 78: case 79: /* Extended 64-bit ID. */
    case 80: case 81: /* Extended 64-bit and 128-bit IDs together. */
        return 1;
    default:
        return 0;
    }
}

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
#define WANI_TERMINAL_ANSI 1u
#define WANI_TERMINAL_UTF16 2u
#define WANI_TERMINAL_EVENT 4u
#define WANI_TERMINAL_PEEK 8u
#define WANI_TERMINAL_MODE 1u
#define WANI_TERMINAL_CODE_PAGE 2u
#define WANI_TERMINAL_EVENT_COUNT 3u
#define WANI_TERMINAL_SCREEN 4u
#define WANI_TERMINAL_SCREEN_EX 5u
#define WANI_TERMINAL_CURSOR 6u
#define WANI_TERMINAL_LARGEST_WINDOW 7u
#define WANI_FILE_BASIC 1u
#define WANI_FILE_IDENTITY 2u
#define WANI_FILE_INDEX 3u
#define WANI_FILE_ALIGNMENT 4u
#define WANI_FILE_COMPRESSION 5u
#define WANI_FILE_SUMMARY 6u
#define WANI_FILE_SUMMARY_WITH_VOLUME 7u
#define WANI_FILE_STAT 8u
#define WANI_FILE_CASE_SENSITIVITY 9u
#define WANI_FILE_STAT_LX 10u
#define WANI_FILE_REMOTE 11u
#define WANI_FILE_LINKS 12u
#define WANI_FILE_EA_SIZE 13u
#define WANI_FILE_REMOTE_PROTOCOL 14u
#define WANI_FILE_STANDARD 15u
#define WANI_FILE_POSITION 16u
#define WANI_PATH_BASIC 0u
#define WANI_PATH_QUERY_SHIFT 16u
#define WANI_PATH_GRANT_MASK UINT32_C(0xffff)
#define WANI_FILE_CASE_SENSITIVE_DIRECTORY 1u
#define WANI_VOLUME_INFO 1u
#define WANI_VOLUME_FILESYSTEM 2u
#define WANI_VOLUME_SPACE 3u
#define WANI_VOLUME_USAGE 4u
#define WANI_VOLUME_DEVICE 5u
#define WANI_VOLUME_SECTORS 6u
#define WANI_VOLUME_ATTRIBUTES 7u
#define WANI_VOLUME_FULL_SPACE 8u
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

#if defined(__wasm__)
#define WANI_IMPORT(name) __attribute__((import_module(WANI_ABI_MODULE), import_name(name)))
#else
#define WANI_IMPORT(name)
#endif
#ifdef __cplusplus
extern "C" {
#endif
/* Paths are UTF-8 relative paths. Results are written only on success, except
 * read also writes a zero byte count on end-of-file. Handles are session-local.
 * Pointers use the module's address width and identify managed guest mappings.
 * Transfer lengths, result counts and handles are 32-bit in both widths.
 */
/* Open from an input or output grant ID or a session directory listing handle. */
WANI_IMPORT("open") uint32_t wani_open(uint32_t directory, const char* path,
    uint32_t path_bytes, uint32_t mode, uint32_t* handle);
WANI_IMPORT("read") uint32_t wani_read(uint32_t handle, uint64_t offset,
    void* buffer, uint32_t capacity, uint32_t* transferred);
WANI_IMPORT("write") uint32_t wani_write(uint32_t handle, uint64_t offset,
    const void* buffer, uint32_t length, uint32_t* transferred);
/* Copy between open files at explicit byte offsets. Success writes the byte count. */
WANI_IMPORT("file_copy_range") uint32_t wani_file_copy_range(uint32_t source, uint32_t destination,
    uint64_t source_offset, uint64_t destination_offset, uint32_t length, uint32_t* transferred);
WANI_IMPORT("close") uint32_t wani_close(uint32_t handle);
WANI_IMPORT("file_duplicate") uint32_t wani_file_duplicate(uint32_t handle, uint32_t* new_handle);
/* Open the same ordinary file with independent state using a read or metadata mode. */
WANI_IMPORT("file_reopen") uint32_t wani_file_reopen(uint32_t handle, uint32_t mode, uint32_t* new_handle);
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
/* The low 16 bits select a grant. The high 16 bits select the result record. */
WANI_IMPORT("path_info") uint32_t wani_get_path_info(uint32_t options, const char* path,
    uint32_t path_bytes, void* info);
/* Use the same selectors with a session directory listing handle as the root. */
WANI_IMPORT("path_info_at") uint32_t wani_get_path_info_at(uint32_t directory, uint32_t kind,
    const char* path, uint32_t path_bytes, void* info);
typedef struct wani_file_stat {
    uint64_t index;
    int64_t creation_time, access_time, write_time, change_time;
    uint64_t allocation_size, size;
    uint32_t attributes, reparse_tag, links, device_type, device_characteristics, reserved;
    uint64_t volume_serial;
    uint8_t file_id[16];
} wani_file_stat;
typedef struct wani_file_stat_lx {
    uint64_t index;
    int64_t creation_time, access_time, write_time, change_time;
    uint64_t allocation_size, size;
    uint32_t attributes, reparse_tag, links;
    uint32_t flags, uid, gid, mode, device_major, device_minor, reserved;
} wani_file_stat_lx;
/* Opaque volume and file identities for an open object. Compare for equality. */
typedef struct wani_file_identity {
    uint64_t volume;
    uint8_t file[16];
} wani_file_identity;
#define WANI_MAX_VOLUME_LABEL 256u
typedef struct wani_volume_info {
    int64_t creation_time;
    uint32_t serial;
    uint16_t label_units;
    uint8_t supports_objects, reserved;
    uint16_t label[WANI_MAX_VOLUME_LABEL];
} wani_volume_info;
#define WANI_MAX_FILESYSTEM_NAME 256u
typedef struct wani_filesystem_info {
    uint32_t attributes, max_component_units;
    uint16_t name_units, reserved;
    uint16_t name[WANI_MAX_FILESYSTEM_NAME];
} wani_filesystem_info;
typedef struct wani_volume_space {
    uint64_t total_units, available_units;
    uint32_t sectors_per_unit, bytes_per_sector;
} wani_volume_space;
typedef struct wani_volume_full_space {
    uint64_t total_units, caller_available_units, actual_available_units;
    uint32_t sectors_per_unit, bytes_per_sector;
} wani_volume_full_space;
/* Counts are in allocation units. Pool and reservation counts may be zero. */
typedef struct wani_volume_usage {
    uint64_t total_units, available_units, pool_unavailable_units;
    uint64_t caller_total_units, caller_available_units, caller_pool_unavailable_units;
    uint64_t used_units, reserved_units, storage_reserve_units;
    uint64_t available_committed_units, pool_available_units;
    uint32_t sectors_per_unit, bytes_per_sector;
} wani_volume_usage;
/* Device class and characteristic bits for the volume containing an open file.
 * Both fields use NT values. */
typedef struct wani_volume_device {
    uint32_t type, characteristics;
} wani_volume_device;
/* Sector sizes and alignment offsets in bytes. Unknown offsets are UINT32_MAX.
 * Flags describe sector and partition alignment and storage capabilities. */
typedef struct wani_volume_sectors {
    uint32_t logical_bytes, atomic_bytes, performance_bytes, filesystem_atomic_bytes;
    uint32_t flags, sector_offset, partition_offset;
} wani_volume_sectors;
/* The volume label query is required. The filesystem query has its own status. */
typedef struct wani_volume_attributes {
    wani_volume_info volume;
    wani_filesystem_info filesystem;
    uint32_t filesystem_status;
} wani_volume_attributes;
WANI_IMPORT("volume_query") uint32_t wani_volume_query(uint32_t handle, uint32_t kind, void* result);
/* Counted UTF-16 name within the grant, starting with a separator. */
WANI_IMPORT("file_name") uint32_t wani_get_file_name(uint32_t handle, void* buffer,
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
typedef struct wani_file_remote_protocol {
    uint32_t protocol, flags;
    uint16_t version, major, minor, revision;
    uint32_t server_capabilities, share_capabilities, share_flags;
} wani_file_remote_protocol;
/* Handle 0 queries granted disk stdin with WANI_FILE_STANDARD or WANI_FILE_POSITION. */
WANI_IMPORT("file_query") uint32_t wani_file_query(uint32_t handle, uint32_t kind, void* result);
/* Zero leaves a field unchanged. Access and write accept -1 to suppress
 * automatic updates for this open file. */
typedef struct wani_file_basic_update {
    int64_t creation, access, write, change;
    uint32_t attributes, reserved;
} wani_file_basic_update;
WANI_IMPORT("file_set_basic") uint32_t wani_set_file_basic(uint32_t handle, const wani_file_basic_update* update);
#define WANI_DELETE_CLEAR 0u
#define WANI_DELETE_WHEN_UNUSED 1u
#define WANI_DELETE_ON_OPEN_RELEASE 2u
WANI_IMPORT("file_delete_pending") uint32_t wani_set_file_delete_pending(uint32_t handle, uint32_t mode);
#define WANI_RENAME_REPLACE UINT32_C(0x80000000)
WANI_IMPORT("file_rename") uint32_t wani_rename_file(uint32_t handle, const char* path, uint32_t length_and_flags);
WANI_IMPORT("resize") uint32_t wani_resize(uint32_t handle, uint64_t size);
WANI_IMPORT("file_allocate") uint32_t wani_file_allocate(uint32_t handle, uint64_t size);
WANI_IMPORT("file_make_sparse") uint32_t wani_file_make_sparse(uint32_t handle);
WANI_IMPORT("file_clear_sparse") uint32_t wani_file_clear_sparse(uint32_t handle);
/* Zero the half-open interval [begin, end) without extending the file. */
WANI_IMPORT("file_zero_range") uint32_t wani_file_zero_range(uint32_t handle, uint64_t begin, uint64_t end);
typedef struct wani_file_range {
    uint64_t offset, length;
} wani_file_range;
/* Return whole allocation ranges. A partial result reports BUFFER_OVERFLOW. */
WANI_IMPORT("file_allocated_ranges") uint32_t wani_file_allocated_ranges(uint32_t handle, uint64_t offset,
    uint64_t length, void* buffer, uint32_t capacity, uint32_t* bytes);
WANI_IMPORT("flush") uint32_t wani_flush(uint32_t handle);
WANI_IMPORT("file_flush_cache") uint32_t wani_file_flush_cache(uint32_t handle, uint32_t mode);
/* Try to lock a byte range immediately, or release an exact range. */
WANI_IMPORT("file_lock") uint32_t wani_file_lock(uint32_t handle, uint64_t offset, uint64_t length, uint32_t mode);
/* See wani_directory_class_supported for record classes. Mask length is in UTF-16 bytes.
 * Flags occupy bits 0..3 and the record class occupies bits 8..15.
 * Mask presence is explicit. PEEK leaves the persistent cursor unchanged.
 * Success and BUFFER_OVERFLOW copy returned bytes; count is always written.
 * An empty path with OPEN_DIRECTORY opens the grant root with a fresh cursor. */
WANI_IMPORT("directory_query") uint32_t wani_directory_query(uint32_t handle,
    uint32_t options, const uint16_t* mask, uint32_t mask_bytes,
    void* buffer, uint32_t capacity, uint32_t* transferred);
/* arguments_size writes argc and the size of the NUL-separated UTF-8 block.
 * arguments_get copies that block, including argv[0] and every terminator.
 * An insufficient capacity returns INVALID_PARAMETER without changing memory.
 */
WANI_IMPORT("arguments_size") uint32_t wani_arguments_size(uint32_t* count, uint32_t* bytes);
WANI_IMPORT("arguments_get") uint32_t wani_arguments_get(char* buffer, uint32_t capacity);
/* The launcher's UTF-8 environment block. Zero capacity queries its size. */
WANI_IMPORT("environment_get") uint32_t wani_environment_get(char* buffer, uint32_t capacity, uint32_t* bytes);
/* Opaque identifier of the current guest process. */
WANI_IMPORT("process_id") uint32_t wani_process_id(uint32_t* id);
/* End the current guest with a 32-bit application exit code. */
#if defined(__cplusplus)
[[noreturn]]
#else
_Noreturn
#endif
WANI_IMPORT("process_exit") void wani_process_exit(uint32_t code);
/* Creation time since 1601 UTC and cumulative CPU durations, in 100 ns units. */
typedef struct wani_process_times {
    int64_t creation, kernel, user;
} wani_process_times;
WANI_IMPORT("process_times") uint32_t wani_get_process_times(wani_process_times* times);
typedef struct wani_process_cycles {
    uint64_t total, sample;
} wani_process_cycles;
WANI_IMPORT("process_cycles") uint32_t wani_get_process_cycles(wani_process_cycles* cycles);
/* Session quota and bytes currently charged to guest mappings. */
typedef struct wani_memory_usage {
    uint32_t limit_bytes, committed_bytes;
} wani_memory_usage;
WANI_IMPORT("memory_usage") uint32_t wani_get_memory_usage(wani_memory_usage* result);
/* Highest number of bytes charged to guest mappings during the session. */
WANI_IMPORT("memory_peak") uint32_t wani_get_memory_peak(uint32_t* bytes);

/* VM records use the same layout for both guest address widths. */
typedef struct wani_vm_region {
    uint64_t base, allocation_base, bytes, allocation_bytes, committed_bytes;
    uint32_t allocation_protect, state, protect, type;
} wani_vm_region;
typedef struct wani_vm_range {
    uint64_t address, bytes;
} wani_vm_range;
WANI_IMPORT("vm_allocate") uint32_t wani_vm_allocate(wani_vm_range* range, uint32_t type, uint32_t protect);
WANI_IMPORT("vm_free") uint32_t wani_vm_free(wani_vm_range* range, uint32_t type);
/* Offer complete unused private pages for quota recovery. Commit before reuse. */
WANI_IMPORT("vm_offer") uint32_t wani_vm_offer(uintptr_t address, uintptr_t bytes);
WANI_IMPORT("vm_protect") uint32_t wani_vm_protect(wani_vm_range* range, uint32_t protect, uint32_t* previous);
/* Lock or unlock committed guest pages. The range receives the page-rounded bounds on success. */
WANI_IMPORT("vm_pin") uint32_t wani_vm_pin(wani_vm_range* range, uint32_t lock);
WANI_IMPORT("vm_reset") uint32_t wani_vm_reset(const wani_vm_range* range, uint32_t discard);
WANI_IMPORT("vm_query") uint32_t wani_vm_query(uintptr_t address, wani_vm_region* region);
WANI_IMPORT("vm_readable") uint32_t wani_vm_readable(const void* address, uintptr_t bytes);
/* Check both complete guest ranges before copying. Overlapping ranges are allowed. */
WANI_IMPORT("vm_copy") uint32_t wani_copy_guest_memory(void* destination, const void* source, uintptr_t bytes);
/* File zero creates a page-file section. A nonzero file ID requests a read-only section. */
WANI_IMPORT("section_create") uint32_t wani_section_create(uint64_t bytes, uint32_t protect,
    uint32_t access, uint32_t file, uint32_t* id);
WANI_IMPORT("section_map") uint32_t wani_section_map(uint32_t id, wani_vm_range* range, uint64_t offset, uint32_t protect);
WANI_IMPORT("section_unmap") uint32_t wani_section_unmap(uintptr_t address);
WANI_IMPORT("section_close") uint32_t wani_section_close(uint32_t id);
typedef struct wani_section_info {
    uint64_t bytes;
    uint32_t file_backed, reserved;
} wani_section_info;
WANI_IMPORT("section_query") uint32_t wani_section_query(uint32_t id, wani_section_info* info);
/* Flush a range within one view. Zero bytes requests the remainder of the view. */
WANI_IMPORT("view_flush") uint32_t wani_view_flush(const void* address, uintptr_t bytes);

#define WANI_WAIT_WOKEN 0u
#define WANI_WAIT_MISMATCH 1u
#define WANI_WAIT_TIMED_OUT 2u
/* Compare the low bytes of expected with a naturally aligned 1-, 2-, 4- or
 * 8-byte word. A negative timeout waits indefinitely. Zero polls.
 * The comparison and enrollment are atomic with respect to wake. */
WANI_IMPORT("address_wait") uint32_t wani_address_wait(const volatile void* address,
    uint64_t expected, uint32_t bytes, int64_t timeout_ns, uint32_t* outcome);
/* Wake up to count waiters on this exact address in this process.
 * UINT32_MAX wakes all. The result is the number selected for wakeup. */
WANI_IMPORT("address_wake") uint32_t wani_address_wake(const void* address, uint32_t count, uint32_t* woken);

/* A shared-memory module supplies a thread entry with a 32-bit function
 * selector followed by an argument in the module's pointer width. */
WANI_IMPORT("thread_spawn") uint32_t wani_thread_spawn(uint32_t function, uintptr_t argument,
    uint32_t* thread_id);
WANI_IMPORT("thread_join") uint32_t wani_thread_join(uint32_t thread_id, uint32_t* exit_code);
WANI_IMPORT("thread_id") uint32_t wani_thread_id(void);
/* Yield the calling worker thread's time slice without blocking. */
WANI_IMPORT("thread_yield") uint32_t wani_thread_yield(void);
/* Secondary thread stack addresses. The main thread receives zeroes. */
typedef struct {
    uint64_t reservation, limit, top;
} wani_stack_bounds;
WANI_IMPORT("thread_stack_bounds") void wani_thread_stack_bounds(wani_stack_bounds* bounds);
/* NT timeout ticks. With has_timeout zero the wait is indefinite. */
WANI_IMPORT("thread_wait") uint32_t wani_thread_wait(uint32_t thread_id, uint32_t has_timeout, int64_t ticks);
WANI_IMPORT("thread_close") uint32_t wani_thread_close(uint32_t thread_id);
WANI_IMPORT("thread_exit_code") uint32_t wani_thread_exit_code(uint32_t thread_id, uint32_t* exit_code);
WANI_IMPORT("thread_exit") void wani_thread_exit(uint32_t exit_code);

/* Fill at most WANI_MAX_TRANSFER_BYTES with host-generated random bytes. */
WANI_IMPORT("random_bytes") uint32_t wani_random_bytes(void* buffer, uint32_t length);
/* Stream 1 is stdout, stream 2 is stderr. The broker owns the host handles. */
WANI_IMPORT("stream_write") uint32_t wani_stream_write(uint32_t stream, const void* buffer,
    uint32_t length, uint32_t* transferred);
/* Read the granted stdin stream. A zero capacity checks the grant without reading. */
WANI_IMPORT("stream_read") uint32_t wani_stream_read(void* buffer, uint32_t capacity, uint32_t* transferred);
/* Stream 0 is stdin, 1 is stdout, and 2 is stderr. */
WANI_IMPORT("stream_kind") uint32_t wani_stream_kind(uint32_t stream, uint32_t* kind);
typedef struct wani_terminal_extent {
    int16_t columns, rows;
} wani_terminal_extent;
typedef struct wani_terminal_screen {
    wani_terminal_extent buffer, cursor, max_window;
    int16_t left, top, right, bottom;
    uint16_t attributes, reserved;
} wani_terminal_screen;
typedef struct wani_terminal_screen_ex {
    wani_terminal_screen screen;
    uint16_t popup_attributes, fullscreen;
    uint32_t colors[16];
} wani_terminal_screen_ex;
typedef struct wani_terminal_cursor {
    uint32_t size_percent, visible;
} wani_terminal_cursor;
WANI_IMPORT("terminal_query") uint32_t wani_terminal_query(uint32_t stream, uint32_t kind, void* result);
typedef struct wani_terminal_event {
    uint16_t type, reserved;
    uint32_t payload[4];
} wani_terminal_event;
WANI_IMPORT("terminal_read") uint32_t wani_terminal_read(uint32_t mode, void* buffer, uint32_t capacity,
    uint32_t* transferred);
WANI_IMPORT("terminal_write") uint32_t wani_terminal_write(uint32_t stream, uint32_t encoding,
    const void* buffer, uint32_t length, uint32_t* transferred);
/* Realtime counts 100 ns ticks since 1601-01-01 UTC. Monotonic has an
 * unspecified origin and reports its fixed tick rate in ticks per second. */
typedef struct wani_clock_reading {
    int64_t ticks, ticks_per_second;
} wani_clock_reading;
WANI_IMPORT("clock_read") uint32_t wani_clock_read(uint32_t clock, wani_clock_reading* result);
/* Relative duration or absolute UTC time since 1601, in 100 ns units. */
WANI_IMPORT("clock_wait") uint32_t wani_clock_wait(uint32_t mode, uint64_t ticks);
typedef struct wani_clock_adjustment {
    uint64_t adjustment_100ns, interval_100ns;
    uint32_t disabled, reserved;
} wani_clock_adjustment;
WANI_IMPORT("clock_adjustment") uint32_t wani_get_clock_adjustment(uint32_t precision, wani_clock_adjustment* result);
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
WANI_IMPORT("clock_zone") uint32_t wani_clock_zone(uint32_t mode, wani_time_zone* result);
typedef struct wani_zone_years {
    uint32_t first, last;
} wani_zone_years;
/* Query time zone catalog entries, annual rules, or effective years. */
WANI_IMPORT("clock_zone_lookup") uint32_t wani_clock_zone_lookup(uint32_t kind, uint32_t index_or_year,
    const wani_time_zone* zone, void* result);
/* Convert 100 ns ticks using the host's current local UTC offset. */
WANI_IMPORT("clock_convert") uint32_t wani_clock_convert(uint32_t direction, int64_t ticks, int64_t* result);
/* Convert a calendar date using the selected time zone's rules. */
WANI_IMPORT("clock_calendar") uint32_t wani_clock_calendar(uint32_t mode, const wani_calendar_time* time,
    const wani_time_zone* zone, wani_calendar_time* result);
/* Count bytes. A zero capacity queries the full size. Conversion writes only
 * complete characters that fit. Buffers may overlap. */
WANI_IMPORT("text_convert") uint32_t wani_text_convert(uint32_t direction, const void* source,
    uint32_t source_bytes, void* destination, uint32_t capacity, uint32_t* result_bytes);
/* Compare counted UTF-16 strings. Return -1, 0, or 1 through order. */
WANI_IMPORT("text_compare") uint32_t wani_text_compare(uint32_t ignore_case, const uint16_t* left,
    uint32_t left_units, const uint16_t* right, uint32_t right_units, int32_t* order);
#ifdef __cplusplus
}
#endif
#endif
