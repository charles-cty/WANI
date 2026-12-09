/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>
#include "common/guest_abi.h"
#include "common/file_modes.h"
static unsigned char data[32];
static unsigned char entries[WANI_DIRECTORY_MIN_BATCH_BYTES];
#if defined(WANI_TEST_UNKNOWN_IMPORT)
__attribute__((import_module("host"), import_name("open"))) uint32_t forbidden(void);
#endif
uint32_t wani_main(void)
{
#if defined(WANI_TEST_UNKNOWN_IMPORT)
    return forbidden();
#elif defined(WANI_TEST_NATIVE_VM)
    const uint64_t address = sizeof(uintptr_t) == 8 ? UINT64_C(0x300000000) : UINT32_C(0x40000000);
    const uint32_t commit = 0x1000, reserve = 0x2000, decommit = 0x4000, release = 0x8000;
    const uint32_t read_write = 4;
    const size_t initial = __builtin_wasm_memory_size(0);
    wani_vm_range range = {address, WANI_VM_PAGE_BYTES};
    if (wani_vm_allocate(&range, reserve | commit, read_write) || range.address != address) return 1;
    unsigned char* buffer = (void*)(uintptr_t)address;
    if (wani_random_bytes(buffer, 16)) return 2;
    volatile unsigned char* marker = buffer + WANI_VM_PAGE_BYTES - 1;
    *marker = 37;
    if (wani_vm_free(&range, decommit) || wani_vm_allocate(&range, commit, read_write) || *marker) return 3;
    range.bytes = 0;
    if (wani_vm_free(&range, release) || __builtin_wasm_memory_size(0) != initial) return 4;
    wani_memory_usage usage;
    const uint32_t features = WANI_MEMORY_COUNTED_TRANSFER | WANI_MEMORY_NATIVE_ADDRESS |
        WANI_MEMORY_PAGE_PROTECTION | WANI_MEMORY_SECTION_VIEWS;
    if (wani_get_memory_usage(&usage) || usage.features != features || usage.peak_bytes <= usage.committed_bytes)
        return 5;
    return 0;
#elif defined(WANI_TEST_MEMORY)
    const uint32_t initial = __builtin_wasm_memory_size(0);
    if (initial >= 16) return 1;
    wani_memory_usage usage;
    if (wani_get_memory_usage(&usage)) return 61;
    if (usage.limit_bytes != 1024 * 1024) return 62;
    if (usage.committed_bytes != initial * WANI_PAGE_BYTES) return 63;
    if (__builtin_wasm_memory_grow(0, 16 - initial) != initial) return 2;
    wani_memory_usage* at_end = (wani_memory_usage*)(uintptr_t)(16 * WANI_PAGE_BYTES - sizeof(usage));
    if (wani_get_memory_usage(at_end) || at_end->limit_bytes != 1024 * 1024 ||
        at_end->committed_bytes != at_end->limit_bytes) return 7;
    volatile unsigned char* last = (volatile unsigned char*)(uintptr_t)(16 * WANI_PAGE_BYTES - 1);
    *last = 0x5a;
    if (*last != 0x5a) return 3;
    if (__builtin_wasm_memory_grow(0, 1) != UINT32_MAX) return 4;
    if (__builtin_wasm_memory_size(0) != 16) return 5;
    return 0;
#elif defined(WANI_TEST_BAD_POINTER)
    uint32_t handle;
    /* The wasm64 address would refer to a valid guest buffer if truncated. */
    const uintptr_t invalid = sizeof(uintptr_t) == 8 ?
        (uintptr_t)((UINT64_C(1) << 32) + (uintptr_t)"input.bin") : UINTPTR_MAX;
    wani_open_mode(0, (const char*)invalid, 9, 1, &handle);
    return 0; /* A missing trap must fail the host integration assertion. */
#elif defined(WANI_TEST_BAD_THREAD_ID_POINTER)
    wani_thread_id((uint32_t*)UINTPTR_MAX);
    return 0;
#elif defined(WANI_TEST_BAD_INFO_POINTER)
    const size_t end = __builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    wani_io_query(0, WANI_QUERY_FILE, WANI_FILE_STAT, (void*)(uintptr_t)(end - sizeof(wani_file_stat) + 1));
    return 0;
#elif defined(WANI_TEST_BAD_DIRECTORY_POINTER)
    uint32_t count;
    const size_t end = __builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    wani_directory_query(0, 0, 0, 0, (void*)(uintptr_t)(end - 1), sizeof(entries), &count);
    return 0;
#elif defined(WANI_TEST_BAD_RANDOM_POINTER)
    const size_t end = __builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    wani_random_bytes((void*)(uintptr_t)(end - 16), 17);
    return 0;
#elif defined(WANI_TEST_SPIN)
    volatile uint32_t* counter = (volatile uint32_t*)data;
    for (;;) ++*counter;
#else
    uint32_t thread_id = 0;
    if (wani_thread_id(&thread_id) || thread_id != 1) return 100;
    uint32_t first = 0, second = 0, count = 123;
    if (wani_open_mode(0, "I:/../secret", 12, 1, &first) == 0) return 1;
    if (wani_open_mode(0, "I:/input.bin", 12, 2, &first) != WANI_STATUS_ACCESS_DENIED) return 2;
    if (wani_open_mode(0, "I:/input.bin", 12, 1, &first)) return 3;
    if (wani_io_read(first, WANI_IO_AT, 1, data, 2, &count) || count != 2 || data[0] != 'B' || data[1] != 0) return 4;
    if (wani_io_read(first, WANI_IO_AT, 5, data, 1, &count) != WANI_STATUS_END_OF_FILE || count != 0) return 5;
    if (wani_close(first)) return 6;
    if (wani_open_mode(0, "I:/input.bin", 12, 1, &second) || second == first) return 7;
    if (wani_io_read(first, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_INVALID_HANDLE) return 8;
    if (wani_io_read(second, WANI_IO_AT, UINT64_MAX, data, 1, &count) != WANI_STATUS_INVALID_PARAMETER) return 9;
    if (wani_io_write(second, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED) return 10;
    wani_file_info info;
    if (wani_io_query(second, WANI_QUERY_FILE, WANI_FILE_BASIC, &info) || info.size != 5 || !info.links) return 11;
    info.size = 123;
    if (wani_io_query(first, WANI_QUERY_FILE, WANI_FILE_BASIC, &info) != WANI_STATUS_INVALID_HANDLE || info.size != 123) return 12;
    if (wani_resize(second, 0) != WANI_STATUS_ACCESS_DENIED) return 13;
    if (wani_file_flush(second, WANI_FLUSH_FULL) != WANI_STATUS_ACCESS_DENIED) return 14;
    if (wani_file_set_sparse(second, 0) != WANI_STATUS_ACCESS_DENIED ||
        wani_file_set_sparse(first, 0) != WANI_STATUS_INVALID_HANDLE) return 99;
    if (wani_file_flush(second, WANI_FLUSH_DATA_IN_MEMORY) != WANI_STATUS_ACCESS_DENIED ||
        wani_file_set_sparse(second, 2) != WANI_STATUS_INVALID_PARAMETER ||
        wani_file_flush(second, UINT32_MAX) != WANI_STATUS_INVALID_PARAMETER) return 98;
    uint32_t directory;
    if (wani_open_mode(0, "I:/", 3, WANI_OPEN_DIRECTORY, &directory)) return 15;
    uint32_t extra = 99;
    if (wani_open_mode(0, "I:/input.bin", 12, WANI_OPEN_METADATA, &extra) != WANI_STATUS_TOO_MANY_OPENED_FILES) return 35;
    if (wani_io_duplicate(second, &extra) != WANI_STATUS_TOO_MANY_OPENED_FILES || extra != 99) return 54;
    if (wani_get_path_info(0, WANI_FILE_BASIC, "I:/", 3, &info) || !(info.attributes & 0x10u)) return 36;
    if (wani_get_path_info(0, WANI_FILE_BASIC, "O:/output.bin", 13, &info) || info.size != 5 || (info.attributes & 0x10u)) return 37;
    if (wani_get_path_info(0, WANI_FILE_BASIC, "I:/../secret", 12, &info) != WANI_STATUS_INVALID_PARAMETER || info.size != 5) return 38;
    if (wani_get_path_info(second, WANI_FILE_BASIC, "", 0, &info) != 0xc0000103u || info.size != 5)
        return 105; /* STATUS_NOT_A_DIRECTORY */
    if (wani_get_path_info(directory, WANI_FILE_BASIC, "input.bin", 9, &info) || info.size != 5) return 100;
    if (wani_get_path_info(directory, WANI_FILE_BASIC, "../secret", 9, &info) != WANI_STATUS_INVALID_PARAMETER ||
        info.size != 5) return 101;
    wani_file_info root_info;
    if (wani_get_path_info(directory, WANI_FILE_BASIC, "", 0, &root_info) ||
        !(root_info.attributes & 0x10u)) return 104;
    uint16_t mask[] = {'i','n','p','u','t','.','b','i','n'};
    /* Input mask and output deliberately overlap: dispatch must use its copy. */
    for (unsigned i = 0; i < sizeof(mask); ++i) entries[i] = ((unsigned char*)mask)[i];
    if (wani_directory_query(directory, 0, (const uint16_t*)entries, sizeof(mask),
        entries, sizeof(entries), &count) || count != wani_directory_entry_bytes(sizeof(mask))) return 16;
    for (unsigned i = 0; i < sizeof(mask); ++i)
        if (entries[sizeof(wani_directory_entry) + i] != ((unsigned char*)mask)[i]) return 17;
    if (wani_close(directory)) return 18;
    if (wani_get_path_info(directory, WANI_FILE_BASIC, "input.bin", 9, &info) != WANI_STATUS_INVALID_HANDLE ||
        info.size != 5) return 102;
    if (wani_io_duplicate(first, &extra) != WANI_STATUS_INVALID_HANDLE || extra != 99) return 55;
    if (wani_io_duplicate(second, &extra) || extra == second || extra == first) return 56;
    if (wani_io_read(extra, WANI_IO_AT, 1, data, 1, &count) || count != 1 || data[0] != 'B') return 57;
    if (wani_io_write(extra, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED || wani_close(extra)) return 58;
    entries[0] = 99;
    if (wani_directory_query(directory, 0, 0, 0, entries, sizeof(entries), &count) != WANI_STATUS_INVALID_HANDLE ||
        count != 0 || entries[0] != 99) return 19;
    wani_file_stat facts = {.identity.volume = 42};
    if (wani_io_query(first, WANI_QUERY_FILE, WANI_FILE_STAT, &facts) != WANI_STATUS_INVALID_HANDLE ||
        facts.identity.volume != 42) return 20;
    wani_clock_reading clock = {42, 99};
    if (wani_clock_read(0, &clock) != WANI_STATUS_INVALID_PARAMETER ||
        clock.ticks != 42 || clock.ticks_per_second != 99) return 21;
    if (wani_io_query(second, WANI_QUERY_FILE, 0, &facts) != WANI_STATUS_INVALID_PARAMETER ||
        facts.identity.volume != 42) return 22;
    wani_volume_attributes volume;
    if (wani_io_query(second, WANI_QUERY_FILE, WANI_FILE_STAT, &facts) || facts.info.size != 5 || !facts.info.links ||
        wani_io_query(second, WANI_QUERY_VOLUME, WANI_VOLUME_ATTRIBUTES, &volume) || volume.filesystem_status ||
        !volume.filesystem.max_component_units) return 82;
    const wani_file_basic_update times = {.creation = 42};
    if (wani_set_file_basic(second, &times) != WANI_STATUS_ACCESS_DENIED) return 24;
    if (wani_set_file_basic(first, &times) != WANI_STATUS_INVALID_HANDLE) return 25;
    uint32_t metadata;
    if (wani_open_mode(0, "I:/input.bin", 12, WANI_OPEN_METADATA, &metadata)) return 26;
    if (wani_io_query(metadata, WANI_QUERY_FILE, WANI_FILE_BASIC, &info) || info.size != 5) return 27;
    if (wani_io_read(metadata, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED) return 28;
    if (wani_close(metadata)) return 29;
    if (wani_open_mode(0, "O:/output.bin", 13, WANI_OPEN_METADATA, &metadata)) return 30;
    if (wani_io_query(metadata, WANI_QUERY_FILE, WANI_FILE_BASIC, &info) || info.size != 5) return 64;
    if (wani_io_read(metadata, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED ||
        wani_io_write(metadata, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED ||
        wani_resize(metadata, 0) != WANI_STATUS_ACCESS_DENIED) return 65;
    wani_file_basic_update update = {.attributes = WANI_FILE_ATTR_HIDDEN};
    if (wani_set_file_basic(metadata, &update) != WANI_STATUS_ACCESS_DENIED) return 68;
    if (wani_close(metadata)) return 66;
    metadata = 99;
    if (wani_open_mode(0, "O:/share.bin", 12, WANI_CREATE_NEW | WANI_CREATE_DELETE_ON_CLOSE | WANI_OPEN_SHARING |
        WANI_OPEN_SHARE_WRITE, &metadata) || metadata == 99) return 67;
    if (wani_io_read(metadata, WANI_IO_AT, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED ||
        wani_close(metadata)) return 67;
    uint32_t disposable;
    if (wani_open_mode(0, "O:/basic.tmp", 12, WANI_CREATE_NEW | WANI_CREATE_DELETE_ON_CLOSE, &disposable)) return 69;
    update.attributes |= WANI_FILE_ATTR_NORMAL;
    if (wani_set_file_basic(disposable, &update) != WANI_STATUS_INVALID_PARAMETER) return 70;
    if (wani_set_file_delete_pending(second, WANI_DELETE_WHEN_UNUSED) != WANI_STATUS_ACCESS_DENIED ||
        wani_set_file_delete_pending(second, WANI_DELETE_ON_OPEN_RELEASE) != WANI_STATUS_ACCESS_DENIED ||
        wani_set_file_delete_pending(disposable, 3) != WANI_STATUS_INVALID_PARAMETER) return 76;
    if (wani_io_query(disposable, WANI_QUERY_FILE, WANI_FILE_BASIC, &info) || (info.attributes & WANI_FILE_ATTR_HIDDEN) ||
        wani_close(disposable)) return 71;
    count = 77;
    if (wani_io_read(wani_inherited_handle(0), WANI_IO_SEQUENTIAL, 0, data, 1, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 31;
    uint32_t stream_kind = 42;
    if (wani_io_query(wani_inherited_handle(0), WANI_QUERY_OBJECT, WANI_OBJECT_KIND, &stream_kind) != WANI_STATUS_INVALID_HANDLE || stream_kind != 42) return 33;
    if (wani_io_query(wani_inherited_handle(3), WANI_QUERY_OBJECT, WANI_OBJECT_KIND, &stream_kind) != WANI_STATUS_INVALID_HANDLE || stream_kind != 42) return 34;
    if (wani_terminal_query(wani_inherited_handle(3), WANI_TERMINAL_MODE, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 91;
    if (wani_terminal_query(wani_inherited_handle(0), WANI_TERMINAL_MODE, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 93;
    wani_terminal_screen screen = {.buffer = {17, 23}, .reserved = 99};
    if (wani_terminal_query(wani_inherited_handle(0), WANI_TERMINAL_SCREEN, &screen) != WANI_STATUS_INVALID_HANDLE ||
        screen.buffer.columns != 17 || screen.reserved != 99) return 97;
    if (wani_terminal_read(wani_inherited_handle(0), WANI_TERMINAL_UTF16, data, 2, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 94;
    if (wani_terminal_write(wani_inherited_handle(1), WANI_TERMINAL_UTF16, data, 1, &count) != WANI_STATUS_INVALID_PARAMETER || count != 77)
        return 92;
    uint32_t text_bytes = 99;
    if (wani_text_convert(WANI_OEM_TO_UTF16, "A!", 2, 0, 0, &text_bytes) || text_bytes != 4) return 39;
    data[1] = 'A'; data[2] = '!';
    if (wani_text_convert(WANI_ANSI_TO_UTF16, data + 1, 2, data + 1, 4, &text_bytes) ||
        text_bytes != 4 || data[1] != 'A' || data[2] || data[3] != '!' || data[4]) return 40;
    if (wani_text_convert(WANI_UTF16_TO_OEM, data + 1, 4, data + 1, 1, &text_bytes) ||
        text_bytes != 1 || data[1] != 'A' || data[2]) return 41;
    if (wani_text_convert(WANI_UTF16_TO_ANSI, data + 1, 3, data + 1, 4, &text_bytes) !=
        WANI_STATUS_INVALID_PARAMETER || text_bytes != 1 || data[1] != 'A') return 42;
    data[0] = 0xcc;
    data[1] = 0xdd;
    if (wani_text_convert(WANI_UTF8_TO_UTF16 | WANI_TEXT_STRICT, "\xff", 1, data, 2, &text_bytes) !=
        WANI_STATUS_NO_UNICODE_TRANSLATION || text_bytes != 1 || data[0] != 0xcc || data[1] != 0xdd) return 72;
    if (wani_open_mode(0, "O:/", 3, WANI_OPEN_DIRECTORY_METADATA | WANI_OPEN_SHARING |
        WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE | WANI_OPEN_SHARE_DELETE, &directory)) return 45;
    if (wani_directory_query(directory, 0, 0, 0, entries, sizeof(entries), &count) != WANI_STATUS_ACCESS_DENIED)
        return 47;
    if (wani_get_path_info(directory, WANI_FILE_BASIC, "output.bin", 10, &info) != WANI_STATUS_ACCESS_DENIED)
        return 103;
    wani_volume_space space;
    if (wani_io_query(directory, WANI_QUERY_VOLUME, WANI_VOLUME_SPACE, &space) || !space.total_units ||
        !space.bytes_per_sector || space.available_units > space.total_units) return 48;
    uint16_t root_name = 0;
    uint32_t name_bytes = 0;
    if (wani_get_file_name(directory, &root_name, sizeof(root_name), &name_bytes) ||
        name_bytes != sizeof(root_name) || root_name != '\\') return 78;
    if (wani_close(directory)) return 49;
    if (wani_get_file_name(directory, &root_name, sizeof(root_name), &name_bytes) != WANI_STATUS_INVALID_HANDLE ||
        name_bytes != sizeof(root_name) || root_name != '\\') return 79;
    space.total_units = 99;
    if (wani_io_query(directory, WANI_QUERY_VOLUME, WANI_VOLUME_SPACE, &space) != WANI_STATUS_INVALID_HANDLE || space.total_units != 99)
        return 50;
    if (wani_clock_wait(0, 0) != WANI_STATUS_INVALID_PARAMETER ||
        wani_clock_wait(WANI_CLOCK_WAIT_RELATIVE, UINT64_MAX) != WANI_STATUS_INVALID_PARAMETER) return 59;
    wani_clock_reading uptime = {99, 0};
    if (wani_clock_read(UINT32_MAX, &uptime) != WANI_STATUS_INVALID_PARAMETER ||
        uptime.ticks != 99 || uptime.ticks_per_second != 0) return 60;
    if (wani_clock_read(WANI_CLOCK_UPTIME, &uptime) || uptime.ticks < 0 ||
        uptime.ticks_per_second != 10000000) return 61;
    if (wani_clock_read(WANI_CLOCK_ACTIVE_UPTIME, &uptime) || uptime.ticks < 0 ||
        uptime.ticks_per_second != 10000000) return 73;
    uint32_t process_id = 0;
    if (wani_process_id(&process_id) || !process_id) return 62;
    wani_process_times process_times;
    if (wani_get_process_times(&process_times) || process_times.creation <= 0 ||
        process_times.kernel < 0 || process_times.user < 0) return 63;
    wani_process_cycles* cycles = (void*)(uintptr_t)(3 * WANI_PAGE_BYTES - sizeof(*cycles));
    if (wani_get_process_cycles(cycles) || !cycles->total || !cycles->sample) return 90;
    if (wani_random_bytes((void*)(uintptr_t)(3 * WANI_PAGE_BYTES), 0)) return 85;
    if (wani_random_bytes(data, WANI_MAX_TRANSFER_BYTES + 1) != WANI_STATUS_INVALID_PARAMETER) return 86;
    unsigned char* tail = (void*)(uintptr_t)(3 * WANI_PAGE_BYTES - 16);
    if (wani_random_bytes(tail, 16) || wani_random_bytes(data, 16)) return 87;
    unsigned difference = 0;
    for (unsigned i = 0; i < 16; ++i) difference |= tail[i] ^ data[i];
    if (!difference) return 88;
    const uint16_t left[] = {0x00c4, 0, 'z'}, right[] = {0x00e4, 0, 'A'};
    int32_t order = 99;
    if (wani_text_compare(1, left, 3, right, 3, &order) || order != 1) return 52;
    if (wani_text_compare(2, left, 3, right, 3, &order) != WANI_STATUS_INVALID_PARAMETER || order != 1) return 53;
    /* Leave a live handle deliberately: session cleanup must release it. */
    return 0;
#endif
}
