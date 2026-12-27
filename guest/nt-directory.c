/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

typedef struct DirectoryLayout {
    uint8_t name, short_name, id64, id128;
    BOOL extended;
} DirectoryLayout;

static const DirectoryLayout directory_layouts[] = {
    [FileDirectoryInformation] = {64},
    [FileFullDirectoryInformation] = {68},
    [FileBothDirectoryInformation] = {94, 68},
    [FileNamesInformation] = {12},
    [FileIdBothDirectoryInformation] = {104, 68, 96},
    [FileIdFullDirectoryInformation] = {80, 0, 72},
    [FileIdExtdDirectoryInformation] = {88, 0, 0, 72, TRUE},
    [FileIdExtdBothDirectoryInformation] = {114, 88, 0, 72, TRUE},
    [FileId64ExtdDirectoryInformation] = {80, 0, 72, 0, TRUE},
    [FileId64ExtdBothDirectoryInformation] = {106, 80, 72, 0, TRUE},
    [FileIdAllExtdDirectoryInformation] = {96, 0, 72, 80, TRUE},
    [FileIdAllExtdBothDirectoryInformation] = {122, 96, 72, 80, TRUE},
};

static void pack_directory_entry(unsigned char* output, uint32_t length, DirectoryLayout layout,
    const wani_directory_entry* entry, const unsigned char* name)
{
    memset(output, 0, layout.name);
    const uint32_t name_bytes = entry->name_bytes;
    if (layout.name == 12) memcpy(output + 8, &name_bytes, sizeof(name_bytes));
    else {
        const uint64_t sizes[] = {entry->size, entry->allocation_size};
        memcpy(output + 8, &entry->creation_time, 4 * sizeof(int64_t));
        memcpy(output + 40, sizes, sizeof(sizes));
        memcpy(output + 56, &entry->attributes, sizeof(entry->attributes));
        memcpy(output + 60, &name_bytes, sizeof(name_bytes));
        if (layout.extended || layout.name > 64) {
            const unsigned tag_offset = layout.extended ? 68 : 64;
            memcpy(output + tag_offset, &entry->reparse_tag, sizeof(entry->reparse_tag));
        }
        if (layout.id64) memcpy(output + layout.id64, &entry->index, sizeof(entry->index));
        if (layout.id128) memcpy(output + layout.id128, entry->id, sizeof(entry->id));
        if (layout.short_name) {
            output[layout.short_name] = entry->short_name_bytes;
            memcpy(output + layout.short_name + 2, entry->short_name, entry->short_name_bytes);
        }
    }
    memcpy(output + layout.name, name, length - layout.name);
}

static BOOL valid_directory_mask(const UNICODE_STRING* mask)
{
    if (!mask) return TRUE;
    if ((mask->Length & 1) || mask->Length > WANI_DIRECTORY_MAX_NAME_BYTES ||
        (mask->Length && !mask->Buffer)) return FALSE;
    for (unsigned i = 0; i < mask->Length / sizeof(WCHAR); ++i) {
        WCHAR code = mask->Buffer[i];
        if (code < 32 || code == '/' || code == '\\' || code == ':') return FALSE;
    }
    return TRUE;
}

static NTSTATUS read_directory_batch(DirectoryBatch* batch, uint32_t id, uint32_t options,
    const UNICODE_STRING* mask, uint32_t capacity)
{
    if (batch->capacity < capacity) {
        HANDLE heap = GetProcessHeap();
        unsigned char* data = batch->data ? RtlReAllocateHeap(heap, 0, batch->data, capacity) :
            RtlAllocateHeap(heap, 0, capacity);
        if (!data) return STATUS_NO_MEMORY;
        batch->data = data;
        batch->capacity = capacity;
    }
    uint32_t used = 0;
    const NTSTATUS status = (NTSTATUS)wani_directory_query(id, options,
        mask ? mask->Buffer : NULL, mask ? mask->Length : 0, batch->data, capacity, &used);
    batch->cursor = 0;
    batch->used = used;
    return status;
}

static NTSTATUS pack_directory(DirectoryBatch* batch, uint32_t id, uint32_t options,
    BOOL single, const UNICODE_STRING* mask, DirectoryLayout layout, unsigned char* output, ULONG length,
    ULONG_PTR* transferred)
{
    const uint32_t continuation = (options & WANI_DIRECTORY_PEEK) ? WANI_DIRECTORY_PEEK_NEXT : 0;
    /* A short record still needs room for the largest complete PAL entry. */
    const uint32_t desired = single ? 0 : length + length / 2;
    const uint32_t capacity = max(WANI_DIRECTORY_MIN_BATCH_BYTES, min(WANI_MAX_TRANSFER_BYTES, desired));
    unsigned char* previous = NULL;
    uint32_t end = 0;
    while (end < length) {
        const uint32_t start = (end + 7) & ~7u;
        if (start + layout.name + sizeof(WCHAR) > length && previous) break;
        if ((options & WANI_DIRECTORY_RESTART) || batch->cursor == batch->used) {
            const NTSTATUS status = read_directory_batch(batch, id, options, mask, capacity);
            if (status || !batch->used) return end ? STATUS_SUCCESS : status;
            options = continuation;
            mask = NULL;
        }
        if (batch->used - batch->cursor < sizeof(wani_directory_entry)) __builtin_trap();
        const unsigned char* fact = batch->data + batch->cursor;
        wani_directory_entry entry;
        memcpy(&entry, fact, sizeof(entry));
        const uint32_t fact_bytes = wani_directory_entry_bytes(entry.name_bytes);
        if (!entry.name_bytes || entry.name_bytes > WANI_DIRECTORY_MAX_NAME_BYTES ||
            entry.short_name_bytes > sizeof(entry.short_name) || fact_bytes > batch->used - batch->cursor)
            __builtin_trap();
        const uint32_t bytes = layout.name + entry.name_bytes;
        if (bytes > length - start) {
            if (previous) break;
            pack_directory_entry(output, length, layout, &entry, fact + sizeof(entry));
            *transferred = length;
            return STATUS_BUFFER_OVERFLOW;
        }
        if (previous) {
            const uint32_t next = output + start - previous;
            memcpy(previous, &next, sizeof(next));
            memset(output + end, 0, start - end);
        }
        previous = output + start;
        pack_directory_entry(previous, bytes, layout, &entry, fact + sizeof(entry));
        end = start + bytes;
        *transferred = end;
        batch->cursor += fact_bytes;
        if (single) break;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS query_directory(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc,
    void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    FILE_INFORMATION_CLASS kind, ULONG options, BOOL single, UNICODE_STRING* mask)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    io->Information = 0;
    unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    GuestOpenFile* file = wani_nt_handles[slot].file;
    if (!file->directory) return io->Status = STATUS_NOT_A_DIRECTORY;
    if (event || apc || context) return io->Status = STATUS_NOT_SUPPORTED;
    if ((unsigned)kind >= ARRAYSIZE(directory_layouts) || !directory_layouts[kind].name)
        return io->Status = STATUS_INVALID_INFO_CLASS;
    if (!(file->access & FILE_LIST_DIRECTORY)) return io->Status = STATUS_ACCESS_DENIED;
    const DirectoryLayout layout = directory_layouts[kind];
    if (length < ((layout.name + 9u) & ~7u)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (length > WANI_MAX_TRANSFER_BYTES || !valid_directory_mask(mask)) return io->Status = STATUS_INVALID_PARAMETER;
    if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    DirectoryBatch peek = {0};
    DirectoryBatch* batch = options & WANI_DIRECTORY_PEEK ? &peek : &file->listing;
    ULONG_PTR transferred = 0;
    NTSTATUS status = pack_directory(batch, wani_nt_handles[slot].id, options, single, mask, layout, buffer, length, &transferred);
    if (peek.data) RtlFreeHeap(GetProcessHeap(), 0, peek.data);
    io->Information = transferred;
    return io->Status = status;
}

NTSTATUS WINAPI NtQueryDirectoryFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc,
    void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    FILE_INFORMATION_CLASS kind, BOOLEAN single, UNICODE_STRING* mask, BOOLEAN restart)
{
    const ULONG options = restart ? WANI_DIRECTORY_RESTART : 0;
    return query_directory(handle, event, apc, context, io, buffer, length, kind, options, single, mask);
}

NTSTATUS WINAPI NtQueryDirectoryFileEx(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc,
    void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    FILE_INFORMATION_CLASS kind, ULONG flags, UNICODE_STRING* mask)
{
    const ULONG restart_scan = 0x01, return_single_entry = 0x02, no_cursor_update = 0x10;
    if (flags & ~(restart_scan | return_single_entry | no_cursor_update)) {
        io->Information = 0;
        return io->Status = STATUS_NOT_SUPPORTED;
    }
    ULONG options = 0;
    if (flags & restart_scan) options |= WANI_DIRECTORY_RESTART;
    if (flags & no_cursor_update) options |= WANI_DIRECTORY_PEEK;
    return query_directory(handle, event, apc, context, io, buffer, length, kind, options, flags & return_single_entry, mask);
}

_Static_assert(sizeof(wani_directory_entry) == 112, "PAL directory entry layout");
