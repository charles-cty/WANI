# Directory enumeration

The guest supports synchronous `NtQueryDirectoryFile`, `NtQueryDirectoryFileEx`, and WINE's
`FindFirstFileW`, `FindFirstFileExW`, `FindNextFileW`, and `FindClose` for granted
directories. `GetFileInformationByHandleEx` can also enumerate a directory
opened with `CreateFileW`, `FILE_LIST_DIRECTORY`, `OPEN_EXISTING`, and
`FILE_FLAG_BACKUP_SEMANTICS`. Use `CreateDirectoryW` with null security
attributes to create a new directory under the output grant. Rename, delete,
notifications, and asynchronous queries remain unsupported.

## Authority and lifetime

Open a directory with `NtOpenFile` or `NtCreateFile`, `FILE_OPEN`,
`FILE_LIST_DIRECTORY | SYNCHRONIZE` (or `FILE_GENERIC_READ`), and
`FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT`. The backup-intent option
is accepted without adding authority. Sharing can be read-only or all three
share bits. The broker uses stricter read sharing and holds ancestors without
delete sharing for the opened handle's lifetime.

Both grants permit listing. The output grant permits exclusive creation of
new files and directories. Each opened directory has its own
host cursor, including repeated opens of a grant root. Directory handles count
toward the session handle limit. Close or session exit releases the cursor and
ancestor handles. File reads, writes, and resizing cannot use directory handles.

The existing component checks apply to directory opens: no parent traversal,
absolute host path, alternate stream, or reparse traversal. Enumeration may
return a reparse-point entry and its metadata, but opening that entry as a
directory is rejected. Entries named `.` and `..` can be returned by NT; using
them to open a path remains forbidden. Enumeration reports live filesystem
state, not a transactional snapshot. Concurrent file additions and removals
follow host NT behavior.

## NT records and cursor semantics

The records contain fixed-width fields and UTF-16 names. The name offsets
below are measured from the start of each record. Records use the NT
`NextEntryOffset` chain and contain no native pointers or handles. The broker
clears the output buffer before calling NT so padding contains zeros.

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

The backing filesystem must support the selected class. The guest SDK
provides all class values. For layouts beyond the pinned Wine type declarations,
use the Microsoft structure definitions. [File information classes](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_file_information_class)

The host NT implementation supplies case-insensitive wildcard matching,
including DOS wildcard characters, single-entry mode, restart, captured masks,
and continuation. The first cursor-updating query captures the mask. Future
cursor-updating queries keep that mask. Restart returns to the beginning of the
captured search. A failed initial match and an exhausted cursor can have different
statuses. Small buffers can produce an error, an initial partial record with
`STATUS_BUFFER_OVERFLOW`, or a later successful zero-byte result. Callers must
inspect status and byte count, and provide a larger buffer when required.

`NtQueryDirectoryFileEx` supports `SL_RESTART_SCAN` (`0x01`),
`SL_RETURN_SINGLE_ENTRY` (`0x02`), and `SL_NO_CURSOR_UPDATE` (`0x10`). The
no-update flag leaves the shared cursor unchanged. For example, combine
`SL_NO_CURSOR_UPDATE` with `SL_RETURN_SINGLE_ENTRY` and pass a mask to get the
first match for that mask while preserving the current search. Ordinary
queries share one cursor and captured mask across both NT entry points and
across duplicate handles. Other flags return `STATUS_NOT_SUPPORTED` before
querying the cursor. Direct SDK callers can declare `NtQueryDirectoryFileEx`
with the Windows signature, since the pinned Wine header does not declare it.

Requests support at most 65,536 output bytes and a 255-code-unit mask. Masks are
single components: separators, colon, NUL, and control characters are rejected.
Other record classes and event/APC completion are rejected. The direct native
comparison covers all twelve classes and buffer sizes around their fixed headers,
then retries, continues, and restarts each search.

## Internal WANI ABI

`wani_open` mode `WANI_OPEN_DIRECTORY` (3) opens a directory. An empty relative
path selects the grant root; other paths use the normal component policy.
`WANI_CREATE_DIRECTORY` (5) creates one new output directory and opens a cursor
on it. The relative path must be nonempty and its parent must exist.
`wani_directory_query(handle, options, mask, mask_bytes, buffer, capacity,
transferred)` performs one query. The record class occupies options bits 8–15.
Bits 0, 1, 2, and 3 select single-entry, restart, mask presence, and a query
that leaves the cursor unchanged. The mask flag distinguishes a null mask
from an explicitly empty mask.

The worker validates every guest range before dispatch, copies the mask, and
checks returned byte counts. Success and `STATUS_BUFFER_OVERFLOW` copy the
reported bytes; other operation errors preserve the output buffer. A dispatched
query always writes the transferred count, including zero on errors. The count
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
.\build\wani.exe run .\build\win32\scan.wasm .\input .\output > scan.bin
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
