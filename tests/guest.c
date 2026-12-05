/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>
#include "common/guest_abi.h"
static unsigned char data[32];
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
    wani_open(1, (const char*)invalid, 9, 1, &handle);
    return 0; /* A missing trap must fail the host integration assertion. */
#elif defined(WANI_TEST_BAD_INFO_POINTER)
    const size_t end = __builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    wani_file_query(0, WANI_FILE_SUMMARY, (void*)(uintptr_t)(end - sizeof(wani_file_summary) + 1));
    return 0;
#elif defined(WANI_TEST_BAD_DIRECTORY_POINTER)
    uint32_t count;
    const size_t end = __builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    wani_directory_query(0, 12u << 8, 0, 0, (void*)(uintptr_t)(end - 1), 2, &count);
    return 0;
#elif defined(WANI_TEST_BAD_RANDOM_POINTER)
    const size_t end = __builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    wani_random_bytes((void*)(uintptr_t)(end - 16), 17);
    return 0;
#elif defined(WANI_TEST_SPIN)
    volatile uint32_t* counter = (volatile uint32_t*)data;
    for (;;) ++*counter;
#else
    uint32_t first = 0, second = 0, count = 123;
    if (wani_open(1, "../secret", 9, 1, &first) == 0) return 1;
    if (wani_open(1, "input.bin", 9, 2, &first) != WANI_STATUS_ACCESS_DENIED) return 2;
    if (wani_open(1, "input.bin", 9, 1, &first)) return 3;
    if (wani_read(first, 1, data, 2, &count) || count != 2 || data[0] != 'B' || data[1] != 0) return 4;
    if (wani_read(first, 5, data, 1, &count) != WANI_STATUS_END_OF_FILE || count != 0) return 5;
    if (wani_close(first)) return 6;
    if (wani_open(1, "input.bin", 9, 1, &second) || second == first) return 7;
    if (wani_read(first, 0, data, 1, &count) != WANI_STATUS_INVALID_HANDLE) return 8;
    if (wani_read(second, UINT64_MAX, data, 1, &count) != WANI_STATUS_INVALID_PARAMETER) return 9;
    if (wani_write(second, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED) return 10;
    wani_file_info info;
    if (wani_file_query(second, WANI_FILE_BASIC, &info) || info.size != 5 || !info.links) return 11;
    info.size = 123;
    if (wani_file_query(first, WANI_FILE_BASIC, &info) != WANI_STATUS_INVALID_HANDLE || info.size != 123) return 12;
    if (wani_resize(second, 0) != WANI_STATUS_ACCESS_DENIED) return 13;
    if (wani_flush(second) != WANI_STATUS_ACCESS_DENIED) return 14;
    if (wani_file_clear_sparse(second) != WANI_STATUS_ACCESS_DENIED ||
        wani_file_clear_sparse(first) != WANI_STATUS_INVALID_HANDLE) return 99;
    if (wani_file_flush_cache(second, WANI_FLUSH_DATA_IN_MEMORY) != WANI_STATUS_ACCESS_DENIED ||
        wani_file_flush_cache(second, 0) != WANI_STATUS_INVALID_PARAMETER ||
        wani_file_flush_cache(second, UINT32_MAX) != WANI_STATUS_INVALID_PARAMETER) return 98;
    uint32_t directory;
    if (wani_open(1, "", 0, WANI_OPEN_DIRECTORY, &directory)) return 15;
    uint32_t extra = 99;
    if (wani_open(1, "input.bin", 9, WANI_OPEN_METADATA, &extra) != WANI_STATUS_TOO_MANY_OPENED_FILES) return 35;
    if (wani_file_duplicate(second, &extra) != WANI_STATUS_TOO_MANY_OPENED_FILES || extra != 99) return 54;
    if (wani_get_path_info(1, "", 0, &info) || !(info.attributes & 0x10u)) return 36;
    if (wani_get_path_info(2, "output.bin", 10, &info) || info.size != 5 || (info.attributes & 0x10u)) return 37;
    if (wani_get_path_info(1, "../secret", 9, &info) != WANI_STATUS_INVALID_PARAMETER || info.size != 5) return 38;
    if (wani_get_path_info_at(directory, WANI_PATH_BASIC, "input.bin", 9, &info) || info.size != 5) return 100;
    if (wani_get_path_info_at(directory, WANI_PATH_BASIC, "../secret", 9, &info) != WANI_STATUS_INVALID_PARAMETER ||
        info.size != 5) return 101;
    wani_file_info root_info;
    if (wani_get_path_info_at(directory, WANI_PATH_BASIC, "", 0, &root_info) ||
        !(root_info.attributes & 0x10u)) return 104;
    uint16_t mask[] = {'i','n','p','u','t','.','b','i','n'};
    /* Input mask and output deliberately overlap: dispatch must use its copy. */
    for (unsigned i = 0; i < sizeof(mask); ++i) data[i] = ((unsigned char*)mask)[i];
    if (wani_directory_query(directory, (12u << 8) | WANI_DIRECTORY_MASK,
        (const uint16_t*)data, sizeof(mask), data, sizeof(data), &count) || count != 30) return 16;
    if (data[12] != 'i' || data[13] != 0 || data[28] != 'n') return 17;
    if (wani_close(directory)) return 18;
    if (wani_get_path_info_at(directory, WANI_PATH_BASIC, "input.bin", 9, &info) != WANI_STATUS_INVALID_HANDLE ||
        info.size != 5) return 102;
    if (wani_file_duplicate(first, &extra) != WANI_STATUS_INVALID_HANDLE || extra != 99) return 55;
    if (wani_file_duplicate(second, &extra) || extra == second || extra == first) return 56;
    if (wani_read(extra, 1, data, 1, &count) || count != 1 || data[0] != 'B') return 57;
    if (wani_write(extra, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED || wani_close(extra)) return 58;
    data[0] = 99;
    if (wani_directory_query(directory, 12u << 8, 0, 0, data, sizeof(data), &count) != WANI_STATUS_INVALID_HANDLE ||
        count != 0 || data[0] != 99) return 19;
    wani_file_identity identity = {42, {99}};
    if (wani_file_query(first, WANI_FILE_IDENTITY, &identity) != WANI_STATUS_INVALID_HANDLE ||
        identity.volume != 42 || identity.file[0] != 99) return 20;
    wani_clock_reading clock = {42, 99};
    if (wani_clock_read(0, &clock) != WANI_STATUS_INVALID_PARAMETER ||
        clock.ticks != 42 || clock.ticks_per_second != 99) return 21;
    wani_file_storage storage = {0};
    storage.alignment_bytes = 42;
    if (wani_file_query(second, 0, &storage) != WANI_STATUS_INVALID_PARAMETER ||
        storage.alignment_bytes != 42) return 22;
    if (wani_file_query(first, WANI_FILE_ALIGNMENT, &storage) != WANI_STATUS_INVALID_HANDLE ||
        storage.alignment_bytes != 42) return 23;
    uint64_t index;
    if (wani_file_query(second, WANI_FILE_INDEX, &index) ||
        wani_file_query(second, WANI_FILE_ALIGNMENT, &storage)) return 80;
    wani_file_summary summary;
    if (wani_file_query(second, WANI_FILE_SUMMARY, &summary) ||
        summary.index != index || summary.info.size != 5 || !summary.info.links ||
        summary.alignment_bytes != storage.alignment_bytes || summary.serial || summary.reserved) return 81;
    wani_volume_info volume;
    if (wani_volume_query(second, WANI_VOLUME_INFO, &volume) ||
        wani_file_query(second, WANI_FILE_SUMMARY_WITH_VOLUME, &summary) ||
        summary.serial != volume.serial || summary.index != index) return 82;
    const wani_file_basic_update times = {.creation = 42};
    if (wani_set_file_basic(second, &times) != WANI_STATUS_ACCESS_DENIED) return 24;
    if (wani_set_file_basic(first, &times) != WANI_STATUS_INVALID_HANDLE) return 25;
    uint32_t metadata;
    if (wani_open(WANI_INPUT_DIRECTORY, "input.bin", 9, WANI_OPEN_METADATA, &metadata)) return 26;
    if (wani_file_query(metadata, WANI_FILE_BASIC, &info) || info.size != 5) return 27;
    if (wani_read(metadata, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED) return 28;
    if (wani_close(metadata)) return 29;
    if (wani_open(WANI_OUTPUT_DIRECTORY, "output.bin", 10, WANI_OPEN_METADATA, &metadata)) return 30;
    if (wani_file_query(metadata, WANI_FILE_BASIC, &info) || info.size != 5) return 64;
    if (wani_read(metadata, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED ||
        wani_write(metadata, 0, data, 1, &count) != WANI_STATUS_ACCESS_DENIED ||
        wani_resize(metadata, 0) != WANI_STATUS_ACCESS_DENIED) return 65;
    wani_file_basic_update update = {.attributes = WANI_FILE_ATTR_HIDDEN};
    if (wani_set_file_basic(metadata, &update) != WANI_STATUS_ACCESS_DENIED) return 68;
    if (wani_close(metadata)) return 66;
    metadata = 99;
    if (wani_open(WANI_OUTPUT_DIRECTORY, "share.bin", 9, WANI_CREATE_NEW | WANI_OPEN_SHARING |
        WANI_OPEN_SHARE_WRITE, &metadata) != WANI_STATUS_INVALID_PARAMETER || metadata != 99) return 67;
    uint32_t disposable;
    if (wani_open(WANI_OUTPUT_DIRECTORY, "basic.tmp", 9,
        WANI_CREATE_NEW | WANI_CREATE_DELETE_ON_CLOSE, &disposable)) return 69;
    update.attributes |= WANI_FILE_ATTR_NORMAL;
    if (wani_set_file_basic(disposable, &update) != WANI_STATUS_INVALID_PARAMETER) return 70;
    if (wani_set_file_delete_pending(second, WANI_DELETE_WHEN_UNUSED) != WANI_STATUS_ACCESS_DENIED ||
        wani_set_file_delete_pending(second, WANI_DELETE_ON_OPEN_RELEASE) != WANI_STATUS_ACCESS_DENIED ||
        wani_set_file_delete_pending(disposable, 3) != WANI_STATUS_INVALID_PARAMETER) return 76;
    if (wani_file_query(disposable, WANI_FILE_BASIC, &info) || (info.attributes & WANI_FILE_ATTR_HIDDEN) ||
        wani_close(disposable)) return 71;
    count = 77;
    if (wani_stream_read(data, 1, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 31;
    int64_t converted = 42;
    if (wani_clock_convert(0, 0, &converted) != WANI_STATUS_INVALID_PARAMETER || converted != 42) return 32;
    uint32_t stream_kind = 42;
    if (wani_stream_kind(0, &stream_kind) != WANI_STATUS_INVALID_HANDLE || stream_kind != 42) return 33;
    if (wani_stream_kind(3, &stream_kind) != WANI_STATUS_INVALID_PARAMETER || stream_kind != 42) return 34;
    if (wani_terminal_query(3, WANI_TERMINAL_MODE, &count) != WANI_STATUS_INVALID_PARAMETER || count != 77) return 91;
    if (wani_terminal_query(0, WANI_TERMINAL_MODE, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 93;
    wani_terminal_screen screen = {.buffer = {17, 23}, .reserved = 99};
    if (wani_terminal_query(0, WANI_TERMINAL_SCREEN, &screen) != WANI_STATUS_INVALID_PARAMETER ||
        screen.buffer.columns != 17 || screen.reserved != 99) return 97;
    if (wani_terminal_read(WANI_TERMINAL_UTF16, data, 2, &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 94;
    if (wani_terminal_read(WANI_TERMINAL_EVENT | WANI_TERMINAL_UTF16 | WANI_TERMINAL_PEEK,
        data, sizeof(wani_terminal_event) - 1, &count) != WANI_STATUS_INVALID_PARAMETER || count != 77) return 95;
    if (wani_terminal_read(WANI_TERMINAL_EVENT | WANI_TERMINAL_UTF16 | WANI_TERMINAL_PEEK,
        data, sizeof(wani_terminal_event), &count) != WANI_STATUS_INVALID_HANDLE || count != 77) return 96;
    if (wani_terminal_write(1, WANI_TERMINAL_UTF16, data, 1, &count) != WANI_STATUS_INVALID_PARAMETER || count != 77)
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
    wani_filesystem_info filesystem;
    if (wani_volume_query(second, WANI_VOLUME_FILESYSTEM, &filesystem) || !filesystem.name_units) return 43;
    wani_volume_attributes attributes;
    if (wani_volume_query(second, WANI_VOLUME_ATTRIBUTES, &attributes) || attributes.filesystem_status ||
        attributes.filesystem.name_units != filesystem.name_units ||
        attributes.filesystem.attributes != filesystem.attributes ||
        attributes.filesystem.max_component_units != filesystem.max_component_units ||
        attributes.volume.serial != volume.serial) return 83;
    attributes.filesystem_status = 99;
    if (wani_volume_query(second, UINT32_MAX, &attributes) != WANI_STATUS_INVALID_PARAMETER ||
        attributes.filesystem_status != 99 ||
        wani_volume_query(first, WANI_VOLUME_ATTRIBUTES, &attributes) != WANI_STATUS_INVALID_HANDLE ||
        attributes.filesystem_status != 99) return 84;
    filesystem.name_units = 99;
    if (wani_volume_query(first, WANI_VOLUME_FILESYSTEM, &filesystem) != WANI_STATUS_INVALID_HANDLE || filesystem.name_units != 99)
        return 44;
    if (wani_open(WANI_OUTPUT_DIRECTORY, "", 0, WANI_OPEN_DIRECTORY_METADATA | WANI_OPEN_SHARING |
        WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE | WANI_OPEN_SHARE_DELETE, &directory)) return 45;
    if (wani_volume_query(directory, WANI_VOLUME_FILESYSTEM, &filesystem) || !filesystem.name_units) return 46;
    if (wani_directory_query(directory, 12u << 8, 0, 0, data, sizeof(data), &count) != WANI_STATUS_ACCESS_DENIED)
        return 47;
    if (wani_get_path_info_at(directory, WANI_PATH_BASIC, "output.bin", 10, &info) != WANI_STATUS_ACCESS_DENIED)
        return 103;
    wani_volume_space space;
    if (wani_volume_query(directory, WANI_VOLUME_SPACE, &space) || !space.total_units || !space.bytes_per_sector) return 48;
    wani_volume_usage usage;
    if (wani_volume_query(directory, WANI_VOLUME_USAGE, &usage) || !usage.total_units ||
        usage.bytes_per_sector != space.bytes_per_sector) return 74;
    wani_volume_device device;
    if (wani_volume_query(directory, WANI_VOLUME_DEVICE, &device) || !device.type) return 76;
    uint16_t root_name = 0;
    uint32_t name_bytes = 0;
    if (wani_get_file_name(directory, &root_name, sizeof(root_name), &name_bytes) ||
        name_bytes != sizeof(root_name) || root_name != '\\') return 78;
    if (wani_close(directory)) return 49;
    if (wani_get_file_name(directory, &root_name, sizeof(root_name), &name_bytes) != WANI_STATUS_INVALID_HANDLE ||
        name_bytes != sizeof(root_name) || root_name != '\\') return 79;
    space.total_units = 99;
    if (wani_volume_query(directory, WANI_VOLUME_SPACE, &space) != WANI_STATUS_INVALID_HANDLE || space.total_units != 99)
        return 50;
    usage.total_units = 99;
    if (wani_volume_query(directory, WANI_VOLUME_USAGE, &usage) != WANI_STATUS_INVALID_HANDLE || usage.total_units != 99)
        return 75;
    device = (wani_volume_device){99, 101};
    if (wani_volume_query(directory, WANI_VOLUME_DEVICE, &device) != WANI_STATUS_INVALID_HANDLE ||
        device.type != 99 || device.characteristics != 101) return 77;
    wani_clock_adjustment adjustment = {99, 0, 0, 0};
    if (wani_get_clock_adjustment(0, &adjustment) != WANI_STATUS_INVALID_PARAMETER ||
        adjustment.adjustment_100ns != 99) return 51;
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
