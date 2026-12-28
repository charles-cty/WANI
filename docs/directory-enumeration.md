# Directory enumeration

The guest supports synchronous `NtQueryDirectoryFile`, `NtQueryDirectoryFileEx`, and WINE's
`FindFirstFileW`, `FindFirstFileExW`, `FindNextFileW`, and `FindClose` for granted
directories. `GetFileInformationByHandleEx` can also enumerate a directory
opened with `CreateFileW`, `FILE_LIST_DIRECTORY`, `OPEN_EXISTING`, and
`FILE_FLAG_BACKUP_SEMANTICS`. Use `CreateDirectoryW` with null security
attributes to create a new directory under a writable mount. Notifications and asynchronous queries remain unsupported. Supported rename
and deletion modes are listed in [NT coverage](nt-coverage.md).

## Authority and lifetime

Open a directory with `NtOpenFile` or `NtCreateFile`, `FILE_OPEN`,
`FILE_LIST_DIRECTORY | SYNCHRONIZE` (or `FILE_GENERIC_READ`), and
`FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT`. The backup-intent option
is accepted without adding authority. Sharing can be read-only or all three
share bits. The broker uses stricter read sharing and holds ancestors without
delete sharing for the opened handle's lifetime.

Configured mounts permit listing. A writable mount permits creation of
new files and directories. Each opened directory has its own
host cursor, including repeated opens of a mount root. Directory handles count
toward the session handle limit. Close or session exit releases the cursor and
ancestor handles. File reads, writes, and resizing cannot use directory handles.

The existing component checks apply to directory opens: no parent traversal,
absolute host path, alternate stream, or reparse traversal. Enumeration may
return a reparse-point entry and its metadata, but opening that entry as a
directory is rejected. Entries named `.` and `..` can be returned by NT; using
them to open a path remains forbidden. Enumeration reports live filesystem
state, not a transactional snapshot. Concurrent file additions and removals
follow host NT behavior.
The broker adds mount points and missing namespace ancestors to these results,
including when no matching host directory exists. Mounted entries replace
same-name host entries. Virtual entries share the search's captured mask and
cursor rules, including independent searches and duplicate handles.

## NT records and cursor semantics

The records contain fixed-width fields and UTF-16 names. The name offsets
below are measured from the start of each record. Records use the NT
`NextEntryOffset` chain and contain no native pointers or handles. The guest
builds these records from complete PAL entries and clears their padding.

| NT class | Value | Name offset in bytes | File ID width in bits |
| --- | ---: | ---: | --- |
| `FileDirectoryInformation` | 1 | 64 | |
| `FileFullDirectoryInformation` | 2 | 68 | |
| `FileBothDirectoryInformation` | 3 | 94 | |
| `FileNamesInformation` | 12 | 12 | |
| `FileIdBothDirectoryInformation` | 37 | 104 | 64 |
| `FileIdFullDirectoryInformation` | 38 | 80 | 64 |
| `FileIdExtdDirectoryInformation` | 60 | 88 | 128 |
| `FileIdExtdBothDirectoryInformation` | 63 | 114 | 128 |
| `FileId64ExtdDirectoryInformation` | 78 | 80 | 64 |
| `FileId64ExtdBothDirectoryInformation` | 79 | 106 | 64 |
| `FileIdAllExtdDirectoryInformation` | 80 | 96 | 64 and 128 |
| `FileIdAllExtdBothDirectoryInformation` | 81 | 122 | 64 and 128 |

The Windows backend obtains the complete entry facts through
`FileIdAllExtdBothDirectoryInformation`. The guest SDK formats all twelve
classes from those facts. For layouts beyond the pinned Wine type declarations,
use the Microsoft structure definitions. [File information classes](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_file_information_class)

The host NT implementation supplies case-insensitive wildcard matching,
including DOS wildcard characters, restart, captured masks, and continuation.
The guest buffers complete PAL entries and implements single-entry queries
when it formats NT records. The first cursor-updating query captures the
mask. Later queries keep that mask unless a restart supplies a replacement.
A failed initial match and an exhausted cursor can have different statuses.
Small buffers can produce a length error or a partial record with
`STATUS_BUFFER_OVERFLOW`. The guest retains that complete entry for a retry.
Callers must inspect status and byte count, and provide a larger buffer when
required.

`NtQueryDirectoryFileEx` supports `SL_RESTART_SCAN` (`0x01`),
`SL_RETURN_SINGLE_ENTRY` (`0x02`), and `SL_NO_CURSOR_UPDATE` (`0x10`). The
no-update flag leaves the shared cursor unchanged. For example, combine
`SL_NO_CURSOR_UPDATE` with `SL_RETURN_SINGLE_ENTRY` and pass a mask to get the
first match for that mask while preserving the current search. A multi-entry
query reads successive PAL batches until the caller's buffer is full, the
next entry does not fit, or the search ends. Ordinary
queries share one cursor and captured mask across both NT entry points and
across duplicate handles. Other flags return `STATUS_NOT_SUPPORTED` before
querying the cursor. Include `wani-nt.h` for the `NtQueryDirectoryFileEx`
declaration. Both directory queries also have PE adapters.

Requests support at most 65,536 output bytes and a 255-code-unit mask. Masks are
single components: separators, colon, NUL, and control characters are rejected.
Other record classes and event/APC completion are rejected. The direct native
comparison covers all twelve classes and buffer sizes around their fixed headers,
then retries, continues, and restarts each search.

## Internal WANI ABI

`wani_open` mode `WANI_OPEN_DIRECTORY` (3) opens a directory. An empty relative
path selects the mount root; other paths use the normal component policy.
`WANI_CREATE_DIRECTORY` (5) creates one new output directory and opens a cursor
on it. The relative path must be nonempty and its parent must exist.
`wani_directory_query(handle, options, mask, mask_bytes, buffer, capacity,
transferred)` returns complete portable entries. Bit 0 restarts the search.
Bit 1 starts an independent search on the same directory. Bit 2 continues
that search and requires an empty mask and no other flags. Each open directory
has one independent search, shared by its duplicates. Starting a new one
replaces the previous one. The SDK serializes the batches of each NT query.
A nonempty UTF-16 mask supplies a filter. Capacity is from
640 through 65,536 bytes. Each entry has a 112-byte `wani_directory_entry`,
its UTF-16 name, and zero padding to an 8-byte boundary. The entry includes
timestamps, sizes, attributes, a reparse tag, short-name data, and both file
IDs. The guest selects the NT class and shares its buffered entries across
duplicate handles.

The worker validates every guest range before dispatch, copies the mask, and
checks returned byte counts. Success copies the reported bytes; operation
errors preserve the output buffer. A dispatched query always writes the
transferred count, including zero on errors. The count
is written last if it overlaps the output. Invalid ranges trap. Invalid argument
shapes rejected before dispatch preserve all results. The transport validates
reserved bits, capacities, mask length, and sequence numbers.

## WINE runtime support

The complete `kernelbase/file.c` is compiled with the checked-in directory
search patch. The patch checks critical-section allocation failure and replaces
`FindClose`'s native SEH guard with guest heap-ownership validation on wasm32
and wasm64.
It preserves the function bodies and makes the platform change reviewable.

The guest heap uses a locked free list over pages committed by the VM manager.
It splits and coalesces blocks and reuses freed blocks within the session
memory limit. Path conversion allocates a UTF-16 buffer for each call.
Recursive critical sections serialize access to each search cursor.

## Scanner and tests

`examples/win32/scan.c` uses the find APIs to discover entries under `input/`.
Run the built guest with:

```powershell
.\build\wani.exe run .\build\win32\scan.wasm --mount-ro 'C:\' $PWD --cwd 'C:\' > scan.bin
```

Each binary output record contains three little-endian DWORDs: UTF-16 name
length in bytes, file size, and attributes, followed by the name without a
terminator. The sample skips `.` and `..`, reports reparse metadata without
following targets, and rejects files larger than 4 GiB. Its output is intended
for byte-preserving redirection.

The `directory` suite runs the same direct NT test on native Windows, wasm32,
and wasm64. It checks that repeated no-update queries on a duplicate handle
preserve the existing enumeration. The native and wasm32 Win32 tests compare
a 305-entry fixture with an independent filesystem listing and check Unicode
names, wildcard case and question marks, empty and nested directories,
exact-name lookup, multiple live searches, pagination, restart, and buffer
boundaries. Guest-only tests cover reparse traversal, invalid search handles,
heap exhaustion, and recovery through freed allocations. Broker tests check
grants, cursor independence, stale handles, malformed masks, and rename
exclusion. Runtime tests check overlapping query buffers and invalid guest
memory.
