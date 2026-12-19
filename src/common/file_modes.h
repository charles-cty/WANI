/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_FILE_MODES_H
#define WANI_FILE_MODES_H
#include "guest_abi.h"
/* Backend dispatch modes. The guest ABI uses independent open fields. */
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
#define WANI_OPEN_WRITE_METADATA 11u
#define WANI_OPEN_DIRECTORY_WRITE_METADATA 12u
#define WANI_OPEN_EXISTING 0x10000000u
#define WANI_OPEN_OR_CREATE 0x20000000u
#define WANI_OVERWRITE_EXISTING 0x30000000u
#define WANI_TRUNCATE_EXISTING 0x40000000u
#define WANI_DISPOSITION_MASK 0x70000000u
/* Opens with an explicit disposition set this bit when they create a file. */
#define WANI_OPEN_CREATED WANI_LOCAL_HANDLE_BASE
/* Backend creation flags. */
#define WANI_CREATE_DELETE_ON_CLOSE 0x0100u
#define WANI_CREATE_NO_SHARING 0x0200u
#define WANI_CREATE_TEMPORARY 0x0400u
#define WANI_CREATE_DELETE_ACCESS 0x8000u
#define WANI_CREATE_APPEND_ONLY 0x08000000u
#define WANI_CREATE_ATTR_SHIFT 16u
#define WANI_CREATE_FLAGS (WANI_CREATE_DELETE_ON_CLOSE | WANI_CREATE_NO_SHARING | WANI_CREATE_TEMPORARY | WANI_CREATE_DELETE_ACCESS | \
    WANI_CREATE_APPEND_ONLY | (WANI_CREATE_ATTRIBUTES << WANI_CREATE_ATTR_SHIFT))
/* Optional explicit sharing mask for ordinary file opens and creation. */
#define WANI_OPEN_SHARING 0x0800u
#define WANI_OPEN_SHARE_READ 0x1000u
#define WANI_OPEN_SHARE_WRITE 0x2000u
#define WANI_OPEN_SHARE_DELETE 0x4000u
#define WANI_OPEN_SHARE_FLAGS (WANI_OPEN_SHARING | WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE | WANI_OPEN_SHARE_DELETE)
#define WANI_OPEN_WRITE_THROUGH 0x01000000u
#define WANI_OPEN_SEQUENTIAL 0x02000000u
#define WANI_OPEN_RANDOM 0x04000000u
#define WANI_OPEN_ASYNC 0x80u
#define WANI_OPEN_IO_FLAGS (WANI_OPEN_ASYNC | WANI_OPEN_WRITE_THROUGH | WANI_OPEN_SEQUENTIAL | WANI_OPEN_RANDOM)
#define WANI_OPEN_FLAGS (WANI_CREATE_FLAGS | WANI_OPEN_SHARE_FLAGS | WANI_OPEN_IO_FLAGS | WANI_DISPOSITION_MASK)

static inline wani_open_options wani_options_from_mode(uint32_t mode)
{
    wani_open_options options = {0, 0, 0, 0, 0, 0};
    const uint32_t base = mode & ~WANI_OPEN_FLAGS;
    options.type = WANI_OBJECT_FILE;
    switch (base) {
    case WANI_OPEN_READ: options.access = WANI_ACCESS_READ; break;
    case WANI_CREATE_NEW: options.access = WANI_ACCESS_WRITE; options.disposition = WANI_DISPOSITION_CREATE; break;
    case WANI_CREATE_READ_WRITE: options.access = WANI_ACCESS_READ | WANI_ACCESS_WRITE; options.disposition = WANI_DISPOSITION_CREATE; break;
    case WANI_OPEN_DIRECTORY: options.type = WANI_OBJECT_DIRECTORY; options.access = WANI_ACCESS_LIST; break;
    case WANI_CREATE_DIRECTORY: options.type = WANI_OBJECT_DIRECTORY; options.access = WANI_ACCESS_LIST | WANI_ACCESS_WRITE; options.disposition = WANI_DISPOSITION_CREATE; break;
    case WANI_OPEN_METADATA: options.access = WANI_ACCESS_METADATA; break;
    case WANI_OPEN_DIRECTORY_METADATA: options.type = WANI_OBJECT_DIRECTORY; options.access = WANI_ACCESS_METADATA; break;
    case WANI_OPEN_DELETE_FILE: options.access = WANI_ACCESS_DELETE; break;
    case WANI_OPEN_DELETE_DIRECTORY: options.type = WANI_OBJECT_DIRECTORY; options.access = WANI_ACCESS_DELETE; break;
    case WANI_OPEN_DELETE_PATH: options.type = WANI_OBJECT_ANY; options.access = WANI_ACCESS_DELETE; break;
    case WANI_OPEN_WRITE_METADATA: options.access = WANI_ACCESS_WRITE_METADATA; break;
    case WANI_OPEN_DIRECTORY_WRITE_METADATA: options.type = WANI_OBJECT_DIRECTORY; options.access = WANI_ACCESS_WRITE_METADATA; break;
    default: options.access = UINT32_MAX; break;
    }
    const uint32_t disposition = mode & WANI_DISPOSITION_MASK;
    switch (disposition) {
    case WANI_OPEN_EXISTING: options.disposition = WANI_DISPOSITION_OPEN; break;
    case WANI_OPEN_OR_CREATE: options.disposition = WANI_DISPOSITION_OPEN_IF; break;
    case WANI_OVERWRITE_EXISTING: options.disposition = WANI_DISPOSITION_OVERWRITE_IF; break;
    case WANI_TRUNCATE_EXISTING: options.disposition = WANI_DISPOSITION_OVERWRITE; break;
    }
    options.attributes = (mode >> WANI_CREATE_ATTR_SHIFT) & WANI_CREATE_ATTRIBUTES;
    if (mode & WANI_CREATE_TEMPORARY) options.attributes |= WANI_FILE_ATTR_TEMPORARY;
    options.sharing = mode & WANI_OPEN_SHARING ? (mode >> 12) & 7 : mode & WANI_CREATE_NO_SHARING ? 0 : WANI_SHARE_READ;
    if (mode & WANI_CREATE_DELETE_ACCESS) options.access |= WANI_ACCESS_DELETE;
    if (mode & WANI_CREATE_DELETE_ON_CLOSE) { options.flags |= WANI_OPTION_DELETE_ON_CLOSE; options.access |= WANI_ACCESS_DELETE; }
    if (mode & WANI_CREATE_APPEND_ONLY) options.flags |= WANI_OPTION_APPEND;
    if (mode & WANI_OPEN_WRITE_THROUGH) options.flags |= WANI_OPTION_WRITE_THROUGH;
    if (mode & WANI_OPEN_SEQUENTIAL) options.flags |= WANI_OPTION_SEQUENTIAL;
    if (mode & WANI_OPEN_ASYNC) options.flags |= WANI_OPTION_ASYNC;
    if (mode & WANI_OPEN_RANDOM) options.flags |= WANI_OPTION_RANDOM;
    return options;
}
static inline uint32_t wani_mode_from_options(const wani_open_options* options)
{
    if (options->type > WANI_OBJECT_ANY || options->disposition > WANI_DISPOSITION_OVERWRITE ||
        (options->access & ~63u) || !options->access || (options->sharing & ~7u) ||
        (options->flags & ~63u) || (options->attributes & ~WANI_FILE_ATTRIBUTES)) return UINT32_MAX;
    if ((options->flags & WANI_OPTION_DELETE_ON_CLOSE) && !(options->access & WANI_ACCESS_DELETE)) return UINT32_MAX;
    if ((options->flags & WANI_OPTION_APPEND) && !(options->access & WANI_ACCESS_WRITE)) return UINT32_MAX;
    if (options->attributes && options->disposition == WANI_DISPOSITION_OPEN && options->attributes != WANI_FILE_ATTR_NORMAL) return UINT32_MAX;
    uint32_t mode;
    const uint32_t access = options->access & ~WANI_ACCESS_DELETE;
    if (options->type == WANI_OBJECT_DIRECTORY) {
        if (options->disposition == WANI_DISPOSITION_CREATE && access == (WANI_ACCESS_LIST | WANI_ACCESS_WRITE)) mode = WANI_CREATE_DIRECTORY;
        else if (options->disposition != WANI_DISPOSITION_OPEN) return UINT32_MAX;
        else if (access == WANI_ACCESS_LIST) mode = WANI_OPEN_DIRECTORY;
        else if (access == WANI_ACCESS_METADATA) mode = WANI_OPEN_DIRECTORY_METADATA;
        else if (access == WANI_ACCESS_WRITE_METADATA) mode = WANI_OPEN_DIRECTORY_WRITE_METADATA;
        else if (!access) mode = WANI_OPEN_DELETE_DIRECTORY;
        else return UINT32_MAX;
    } else if (options->type == WANI_OBJECT_ANY) {
        if (options->access != WANI_ACCESS_DELETE || options->disposition != WANI_DISPOSITION_OPEN) return UINT32_MAX;
        mode = WANI_OPEN_DELETE_PATH;
    } else {
        if (access == WANI_ACCESS_READ) mode = WANI_OPEN_READ;
        else if (access == WANI_ACCESS_WRITE) mode = WANI_CREATE_NEW;
        else if (access == (WANI_ACCESS_READ | WANI_ACCESS_WRITE)) mode = WANI_CREATE_READ_WRITE;
        else if (access == WANI_ACCESS_METADATA) mode = WANI_OPEN_METADATA;
        else if (access == WANI_ACCESS_WRITE_METADATA) mode = WANI_OPEN_WRITE_METADATA;
        else if (!access) mode = WANI_OPEN_DELETE_FILE;
        else return UINT32_MAX;
        if (access & WANI_ACCESS_WRITE) {
            if (options->disposition != WANI_DISPOSITION_CREATE)
                mode |= options->disposition == WANI_DISPOSITION_OPEN ? WANI_OPEN_EXISTING :
                    options->disposition == WANI_DISPOSITION_OPEN_IF ? WANI_OPEN_OR_CREATE :
                    options->disposition == WANI_DISPOSITION_OVERWRITE_IF ? WANI_OVERWRITE_EXISTING : WANI_TRUNCATE_EXISTING;
        } else if (options->disposition == WANI_DISPOSITION_OPEN_IF && mode == WANI_OPEN_READ) mode |= WANI_OPEN_OR_CREATE;
        else if (options->disposition != WANI_DISPOSITION_OPEN) return UINT32_MAX;
    }
    if (mode == WANI_CREATE_NEW || mode == WANI_CREATE_READ_WRITE || (mode & WANI_DISPOSITION_MASK)) {
        if (options->access & WANI_ACCESS_DELETE) mode |= WANI_CREATE_DELETE_ACCESS;
        mode |= (options->attributes & WANI_CREATE_ATTRIBUTES) << WANI_CREATE_ATTR_SHIFT;
        if (options->attributes & WANI_FILE_ATTR_TEMPORARY) mode |= WANI_CREATE_TEMPORARY;
    }
    if ((options->access & WANI_ACCESS_DELETE) && access && !(access & WANI_ACCESS_WRITE)) return UINT32_MAX;
    if (options->flags & WANI_OPTION_DELETE_ON_CLOSE) mode |= WANI_CREATE_DELETE_ON_CLOSE;
    if (options->flags & WANI_OPTION_APPEND) mode |= WANI_CREATE_APPEND_ONLY;
    if (options->flags & WANI_OPTION_WRITE_THROUGH) mode |= WANI_OPEN_WRITE_THROUGH;
    if (options->flags & WANI_OPTION_SEQUENTIAL) mode |= WANI_OPEN_SEQUENTIAL;
    if (options->flags & WANI_OPTION_ASYNC) mode |= WANI_OPEN_ASYNC;
    if (options->flags & WANI_OPTION_RANDOM) mode |= WANI_OPEN_RANDOM;
    if ((mode & ~WANI_OPEN_FLAGS) == WANI_OPEN_READ || (mode & ~WANI_OPEN_FLAGS) == WANI_OPEN_METADATA ||
        (mode & ~WANI_OPEN_FLAGS) == WANI_OPEN_DIRECTORY_METADATA ||
        (mode & ~WANI_OPEN_FLAGS) == WANI_OPEN_WRITE_METADATA ||
        (mode & ~WANI_OPEN_FLAGS) == WANI_OPEN_DIRECTORY_WRITE_METADATA ||
        (mode & ~WANI_OPEN_FLAGS) == WANI_CREATE_NEW || (mode & ~WANI_OPEN_FLAGS) == WANI_CREATE_READ_WRITE)
        mode |= WANI_OPEN_SHARING | (options->sharing << 12);
    return mode;
}
static inline uint32_t wani_open_mode(uint32_t directory, const char* path, uint32_t bytes, uint32_t mode, uint32_t* handle)
{
    const wani_open_options options = wani_options_from_mode(mode);
    return wani_open(directory, path, bytes, &options, handle);
}
static inline uint32_t wani_reopen_mode(uint32_t handle, uint32_t mode, uint32_t* result)
{
    const wani_open_options options = wani_options_from_mode(mode);
    return wani_file_reopen(handle, &options, result);
}
#endif
