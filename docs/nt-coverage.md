# Guest NT API coverage

The guest implements 64 NT APIs and provides guest-local compatibility
implementations of `NtFlushInstructionCache` and `NtIsProcessInJob`. The count
includes 23 file and directory APIs. File and directory calls operate under
the input and output directory grants. NT handles are guest-local IDs. Native file handles stay
in the broker. The API count
includes `NtGetTickCount`. It excludes `NtCurrentTeb` and unsupported-operation
stubs such as `NtDeviceIoControlFile`.

The Windows x64 test host's `ntdll.dll` (10.0.26100.33438) exports 494 distinct
`Nt*` names. The guest supports 66 of those names (13.4%), including the
two compatibility entries. The other 428 names are outside the
supported set. The tables describe the supported modes and workflows.

| API | Implemented contract |
| --- | --- |
| `NtCreateFile` | Open a file or directory under a grant, including output creation, writable opens, truncation, and opens with delete access |
| `NtOpenFile` | Open existing files and directories by grant path or relative to a directory listing handle with the same access and sharing rules |
| `NtReadFile` | Synchronous reads with file offsets or sequential reads from granted standard input |
| `NtWriteFile` | Synchronous writes at the current position, an explicit offset, or `FILE_WRITE_TO_END_OF_FILE`. Stdout and stderr accept sequential writes |
| `NtCopyFileChunk` | Synchronous byte-range copy between readable and writable ordinary files at explicit offsets. The destination can also select EOF |
| `NtWaitForSingleObject` | Return immediately for a live synchronous file or directory handle with `SYNCHRONIZE` access. Poll or wait for a live thread handle in nonalertable mode |
| `NtCancelIoFile` | Validate an I/O handle and complete successfully when the guest has no pending request |
| `NtCancelIoFileEx` | Return `STATUS_NOT_FOUND` when a valid I/O handle has no matching pending request |
| `NtLockFile` | Try to acquire a shared or exclusive byte-range lock on an ordinary data handle |
| `NtUnlockFile` | Release one exact byte range on the same open object |
| `NtClose` | Release a guest file, directory, standard stream, DOS device, process, thread, or section handle |
| `NtDuplicateObject` | Duplicate a file, directory, DOS device, or process handle within the current guest process. The call can also close the source |
| `NtQueryInformationFile` | Basic, standard, position, access, mode, network-open, attribute tag, file name, normalized file name, internal index, all information, file ID, alignment, compression, default data stream, stat, stat basic, stat LX, case sensitivity, I/O priority hint, remote device, remote protocol, extended attribute size, and standard link classes |
| `NtSetInformationFile` | Position, EOF, storage allocation, basic attributes, and I/O priority hint, plus deletion and no-replace rename classes on output files created with delete access |
| `NtFlushBuffersFile` | Flush a writable ordinary file through the broker |
| `NtFlushBuffersFileEx` | Full, data-only, or data-and-metadata flush on a writable ordinary file, with an empty parameter list |
| `NtFsControlFile` | Query compression or allocated ranges, set or clear sparse allocation, or zero a range in a writable output |
| `NtQueryAttributesFile` | Basic metadata for a file or directory by grant path or relative to a directory listing handle |
| `NtQueryFullAttributesFile` | Basic metadata, allocation size, and EOF by grant path or relative to a directory listing handle |
| `NtQueryInformationByName` | `FileStatInformation`, `FileStatBasicInformation`, `FileStatLxInformation`, and `FileCaseSensitiveInformation` by grant path or relative to a directory listing handle |
| `NtQueryDirectoryFile` | Synchronous enumeration with twelve record classes, including records with both 64-bit and 128-bit file IDs |
| `NtQueryDirectoryFileEx` | Synchronous queries with the same twelve record classes and optional restart, single-entry, and no-cursor-update flags |
| `NtQueryVolumeInformationFile` | `FileFsDeviceInformation` for files and available standard streams, plus `FileFsVolumeInformation`, `FileFsAttributeInformation`, `FileFsSizeInformation`, both full-size information classes, and `FileFsSectorSizeInformation` for file and directory handles |

Open calls accept case-insensitive absolute guest paths on I:
(input) or O: (output), and `FILE_SYNCHRONOUS_IO_NONALERT |
FILE_NON_DIRECTORY_FILE`. WINE's path adapter also maps the relative `input/`
and `output/` prefixes to those grants. Access masks can use `FILE_GENERIC_READ`
or `FILE_GENERIC_WRITE`, or the corresponding generic bit with `SYNCHRONIZE |
FILE_READ_ATTRIBUTES`. Open calls accept zero or `FILE_ATTRIBUTE_NORMAL`
when opening an existing file. Ordinary opens accept `FILE_WRITE_THROUGH`,
`FILE_SEQUENTIAL_ONLY`, and `FILE_RANDOM_ACCESS`. `FileModeInformation` and the
mode field of `FileAllInformation` report the synchronous mode, write-through,
and the sequential hint for that open. Opens that request
`FILE_OPEN_REPARSE_POINT` still reject reparse points at the grant boundary.

The `RootDirectory` field of `OBJECT_ATTRIBUTES` accepts a directory listing
handle with a nonempty relative name. The original grant controls the child's
access and creation rules. The child retains the directory and its ancestors
until the child closes or moves to another directory. A metadata-only directory
handle has no path lookup authority.

For `FILE_OPEN`, an ordinary file handle with an empty object name reopens
the same file with an independent position. The new handle can read an
input file or an output file when the supplied handle already has data-read
access. Metadata access is available under either grant. Extended attributes,
nonzero initial allocation sizes, and security descriptors are rejected.

Open an existing file under either grant with
`FILE_READ_ATTRIBUTES | SYNCHRONIZE` for metadata access. Win32 callers
can open this kind of handle with zero desired access and `OPEN_EXISTING`.
The resulting handle permits metadata queries only.
Ordinary read and metadata opens accept any combination of `FILE_SHARE_READ`,
`FILE_SHARE_WRITE`, and `FILE_SHARE_DELETE`, including zero. The mask applies
to the file handle. Parent directory handles retain their own sharing policy.

An NT open with `SYNCHRONIZE` and optional `FILE_READ_ATTRIBUTES` can open a
directory for metadata under either grant. It accepts synchronous directory
or backup-intent mode and any combination of the three share flags. An
empty path relative to the grant opens its root. The handle can query the
directory and its volume. Enumeration requires a separate listing handle.
Backup-intent mode can also open an ordinary file for metadata. A trailing
separator requires a directory.

Use `GENERIC_READ | GENERIC_WRITE` for an output file when the same handle
needs both operations. The output grant supports `FILE_CREATE`, writable
`FILE_OPEN`, `FILE_OPEN_IF`, `FILE_OVERWRITE_IF`, and `FILE_OVERWRITE`.
Output mutation is limited to the output grant. Writable output files accept
any combination of the three NT share flags. The
broker permits concurrent readers only when `FILE_SHARE_READ` is set. It
excludes concurrent writers and delete opens. New files support the read-only,
hidden, system, archive, and temporary attributes, and `FILE_DELETE_ON_CLOSE`
with `DELETE` access.

Use `FILE_APPEND_DATA | SYNCHRONIZE` when creating a new append-only output.
The access mask can include `FILE_READ_ATTRIBUTES` or `FILE_GENERIC_READ`.
`NtWriteFile` selects EOF for this handle even if the caller passes an explicit
offset or seeks before the write. A nonempty write advances the shared position
to the end of the written data. Size changes and other content mutations
require full write access.

Use `DUPLICATE_SAME_ACCESS` to duplicate an open file or directory. The
duplicate shares the file position or directory cursor. Each handle can close
independently. Use `OBJ_INHERIT` and `OBJ_PROTECT_CLOSE` to set the duplicate's
handle flags. Add `DUPLICATE_SAME_ATTRIBUTES` to copy the source flags.

Path metadata queries accept both grant roots, ordinary files, and directories.
Set `OBJECT_ATTRIBUTES.RootDirectory` to an open directory listing handle to
query a counted name relative to that directory. An empty relative name
selects the directory itself. A trailing separator requires a directory.
The broker rejects metadata-only handles as lookup roots. It also rejects
parent components, alternate data streams, and reparse points during lookup.
The broker opens and closes a temporary metadata handle within the grant.
The query consumes no session handle.

The stat classes report sizes, timestamps, file IDs, and attributes. The basic
stat class also includes volume identity and device information. The LX stat
class reports which Linux metadata fields the backing filesystem provides.
In `FileStatInformation` and `FileStatLxInformation`, `EffectiveAccess` reports the access of the guest handle
or `FILE_READ_ATTRIBUTES | SYNCHRONIZE` for a by-name query. Case sensitivity
reports the backing directory's attribute. All three classes require a buffer
at least as large as the result record. On success, `IO_STATUS_BLOCK.Information`
is the exact size written. The host filesystem must support the corresponding
NT query on the opened object.

Synchronous, read-only opens with `FILE_OPEN_FOR_BACKUP_INTENT` can open an
existing directory. A generic-read open with read sharing or all three share
bits can also open an existing input file in this mode. The broker applies the
same grant and path checks to both cases.

A successful nonempty explicit-offset transfer updates the synchronous handle's
current position. Zero-byte transfers preserve it. Reads can return a short
count. A subsequent read at EOF returns `STATUS_END_OF_FILE`.
Negative offsets are rejected except for the documented position and append
sentinels. The guest serializes the end-of-file lookup and write for an append.
Output handles exclude external writers. For ordinary file transfers, the guest
writes the completion status and byte count to `IO_STATUS_BLOCK` before
returning. It ignores the completion context. Event and APC completion,
completion ports, and keyed I/O are unsupported.

`NtCopyFileChunk` takes explicit source and destination offsets. A destination
offset of `-1` selects EOF. A nonempty copy at or beyond source EOF returns
`STATUS_END_OF_FILE` and sets the source position to the requested offset.
Pass null event and key pointers and set flags to zero.

`NtQueryInformationFile(FileStandardInformation)` also accepts a live disk
stdin handle granted by `--stdin`. It reports the underlying file's EOF,
allocation size, and standard metadata without consuming input.
`FilePositionInformation` queries or sets the position on the same handle.
Disk stdin accepts explicit-offset reads and read-only or copy-on-write
section creation.

The guest treats synchronous file and directory handles as signaled because
their operations complete before control returns to the caller. The wait uses
guest handle state and completes regardless of the timeout or alertable flag.
For thread handles, a zero timeout polls, a null timeout waits indefinitely,
and a nonzero timeout specifies an NT interval or deadline. An alertable
thread wait returns `STATUS_NOT_SUPPORTED`.

The supported filesystem controls also write their status and byte count
before returning and accept an unused completion context. The caller must
pass null event and APC parameters.

`NtFlushBuffersFileEx` accepts zero or one of `FLUSH_FLAGS_FILE_DATA_ONLY`,
`FLUSH_FLAGS_NO_SYNC`, and `FLUSH_FLAGS_FILE_DATA_SYNC_ONLY`. The Windows
backend issues the selected native flush on the same broker-owned file.

Byte-range locks use nonnegative offsets and positive lengths. Windows arbitrates
conflicts against other opens of the same file. Locks can extend beyond EOF
without changing file size or position. Duplicate handles share locks. An
independent open has separate ownership. Closing the last duplicate releases
that open object's locks. Event and APC completion, keyed locks, and waiting
for a conflicting lock are outside the supported NT modes.

Seeking changes the guest position without changing file size. Resizing requires
write authority. Extension is charged against the remaining cumulative write
budget and the maximum file extent. Truncation does not refund that budget and
does not change the current position. Fixed-size metadata queries preserve the
result on failure. File name, combined information, volume, and filesystem queries can
return partial variable-length data with `STATUS_BUFFER_OVERFLOW`. The host
validates the complete metadata destination before dispatch.

`FileAllocationInformation` sets the requested allocation size of a writable
output file. Reserving space past EOF preserves the logical file size.
Shrinking the allocation can truncate the file according to the filesystem's
allocation units. An allocation of zero truncates a nonempty file. The broker
checks the requested size against the extent limit and charges growth above
the current allocation to the cumulative budget. The guest file position
stays unchanged.

`FileDispositionInformationEx` accepts `FILE_DISPOSITION_DELETE` or zero
to set or clear the same deletion mark as `FileDispositionInformation`.
Combine delete with `FILE_DISPOSITION_POSIX_SEMANTICS` to release the name
when the marked open and its duplicate handles close. Independent open
handles retain access to the original object. Creation-time delete-on-close
and read-only enforcement follow their existing rules.
Timestamps are NT 100 ns ticks since 1601, and metadata comes from the opened
host file. `FileIdInformation` returns the host volume ID and 128-bit file ID
for an already-open file or directory. The pair is suitable for identity
comparison within the host filesystem's guarantees.

Basic metadata updates require a live writable output file.
`FileBasicInformation` accepts positive creation, access, write, and change
timestamps. A zero timestamp leaves that time unchanged. Use −1 for access
or write time to suppress the corresponding automatic updates on that open
file, including through duplicate handles. The accepted
attribute bits are read-only, hidden, system, archive, normal, and temporary.
A zero mask leaves the attributes unchanged. Use `FILE_ATTRIBUTE_NORMAL`
alone to clear the settable attributes.

`FileIoPriorityHintInformation` stores the hint on the guest open object.
Duplicated handles share it. Each independent open starts at normal priority.
Setting accepts the three Win32 hints on any live ordinary file or directory
handle. Querying requires data-read or directory-list access. The hint changes
guest state only. `FileStandardLinkInformation` returns the accessible and
total link counts, with delete-pending and directory flags. Ordinary files and
directories appear on a local disk with no device characteristic flags.
`FileIsRemoteDeviceInformation` returns false. The guest exposes no extended
attributes, so `FileEaInformation` returns zero and the volume capability
flag is clear. `FileRemoteProtocolInformation` returns
`STATUS_INVALID_PARAMETER` for this local disk.

Directory handles, masks, cursor state, and supported record classes are detailed
in [directory enumeration](directory-enumeration.md). Other information classes
are rejected. Shared writable file mappings, asynchronous I/O, process creation,
registry access, and named synchronization objects are outside this implementation.

## Handle attributes

`NtQueryObject` and `NtSetInformationObject` support
`ObjectHandleFlagInformation` for files, filesystem directories, the guest DOS
device directory, and available standard streams. Both flags are local to the
guest handle. Protecting a handle from
close makes `NtClose` return `STATUS_HANDLE_NOT_CLOSABLE` until the flag is
cleared. The current process pseudohandle reports both flags clear and
returns `STATUS_ACCESS_DENIED` on updates. The inherit flag is available
for inspection and copying. The guest has no child process creation.

Each process argument to `NtDuplicateObject` can be the current process
pseudohandle or an open handle with `PROCESS_DUP_HANDLE`. With
`DUPLICATE_CLOSE_SOURCE`, the call closes the source after it validates the
source process and handle, even if target authorization or allocation fails.
A source protected from close stays open. Use a null target process with
`DUPLICATE_CLOSE_SOURCE` to close the source without creating a duplicate.
A file duplicate needs a free handle slot before the source is closed.
Guest handle IDs stay invalid after close.

`NtCompareObjects` compares the guest objects behind two handles. Duplicated
files and directories compare equal. Independent opens of the same path
compare different. The current process pseudohandle and its regular handles
compare equal. DOS device handles and available standard stream handles
identify their guest objects. An invalid or closed handle returns
`STATUS_INVALID_HANDLE`. Distinct live objects return `STATUS_NOT_SAME_OBJECT`.

`NtQueryObject(ObjectNameInformation)` reports the guest DOS object path
of a file or filesystem directory. The counted name uses the `\??\X:\`
prefix for its grant and includes a terminator after the counted characters.
The shared name follows a successful guest rename. Use
`NtQueryInformationFile(FileNormalizedNameInformation)` for filesystem
spelling relative to the grant, including the leading separator.

## DOS device directory

`NtOpenDirectoryObject` opens the guest directory at `\DosDevices` or `\??`
with query access. `NtQueryDirectoryObject` lists `I:` and `O:`. It supports
single-entry and batched queries, a caller-owned enumeration context, and
restart. The aliases have type `SymbolicLink` and match the file access grants.
Open a drive alias with `NtOpenSymbolicLinkObject` and `SYMBOLIC_LINK_QUERY`.
Use a name such as `\DosDevices\I:` or `\??\I:`, or pass a DOS device
directory handle and the relative name `I:`. `NtQuerySymbolicLinkObject`
returns the counted, NUL-terminated guest device path. The optional return
length includes the terminator and reports the required size on short
buffers. Object directory and link handles support close, same-access
duplication, and handle flags.

The `I:` alias targets `\Device\WaniInput` and `O:` targets
`\Device\WaniOutput`. NT file opens, path attribute queries, and the
supported rename modes accept those device prefixes. The broker applies the
same grant, path, and handle checks as for DOS paths.

## Current process

`NtOpenProcess` opens a guest-local handle to the current guest process ID.
Use a null thread ID and unnamed object attributes. Supported access is a
nonzero combination of `PROCESS_QUERY_LIMITED_INFORMATION`,
`PROCESS_QUERY_INFORMATION`, `PROCESS_SET_INFORMATION`, `PROCESS_TERMINATE`,
`PROCESS_VM_OPERATION`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE`,
`PROCESS_DUP_HANDLE`, `PROCESS_CREATE_THREAD`, and `SYNCHRONIZE`. The guest
rejects other IDs and access bits. Query access also grants limited query
access. Process handles support close, duplication, and handle flags. The
current process pseudohandle can be duplicated into a regular process handle.
Use `DUPLICATE_SAME_ACCESS` to retain all guest rights of the source, or
supply an access mask within the source rights. Each open and duplicate uses
a guest handle slot.

`NtQueryInformationProcess` accepts the current process pseudohandle or a
guest process handle with query access.
`ProcessBasicInformation` returns the guest PEB, a pending exit status,
one logical processor in the guest affinity mask, the guest base priority,
the current process ID, and zero for the parent ID.
`ProcessHandleCount` counts open file, directory, DOS device, and process
handles, plus available standard streams. Each duplicate counts separately. `ProcessTimes` returns
the worker's creation time and cumulative kernel and user CPU time, with
zero for the exit time. `ProcessVmCounters` accepts `VM_COUNTERS` or
`VM_COUNTERS_EX`. Its size and working-set fields report backed guest linear
memory. `PeakWorkingSetSize` reports the maximum charge to guest mappings
over the session in bytes. The extended layout reports the current charge as
private usage.
`ProcessCycleTime` returns the worker's accumulated CPU cycles and the
platform cycle counter at the sample. These classes require their exact
structure length.

`ProcessIoCounters` reports the guest's cumulative read and write operations
and actual transferred bytes. Each nonempty `NtReadFile` or `NtWriteFile`
request with a successful transfer counts once, including requests split into
multiple PAL transfers. Reads at EOF count as operations with zero bytes.
The guest reports zero other-operation counters and excludes internal broker
traffic. `ProcessAffinityMask` reports the mask of the one guest processor (1).

`ProcessPriorityClass` reports the guest priority class and a clear foreground
flag. `ProcessBasicInformation.BasePriority` follows that class. The initial
class is normal. `ProcessPriorityBoost` reports whether boosts are disabled.
`ProcessPagePriority` reports the guest's memory priority, initially normal (5).
`ProcessWow64Information` returns a zero guest pointer. The guest executes
as WebAssembly and has no WOW64 process environment block.
`ProcessSessionInformation` returns the guest session ID, zero. Each query
requires its exact output size.

`ProcessCommandLineInformation` returns a `UNICODE_STRING` followed by the
original guest command line and its NUL terminator. A short buffer returns
`STATUS_INFO_LENGTH_MISMATCH` and the
required byte count. The call accepts a larger buffer and reports the bytes
it used. A command line longer than 32,766 UTF-16 units exceeds this class's
string limit.

`ProcessImageFileName` reports `\Device\WaniImage\` followed by the basename
of the launched module. This is a guest image identifier. Opening files uses
the existing input and output grants. The current process pseudohandle and
handles with `PROCESS_QUERY_LIMITED_INFORMATION` can query this class. The
result is a `UNICODE_STRING` followed by the name and its NUL terminator. A
short buffer, including a zero-length buffer, returns
`STATUS_INFO_LENGTH_MISMATCH` and the required byte count. A larger buffer
succeeds and reports the bytes used.

`NtQueryInformationProcess` and `NtSetInformationProcess` accept
`ProcessDefaultHardErrorMode` with an exact four-byte buffer. Updates through
a guest process handle require `PROCESS_SET_INFORMATION`. The NT value inverts
the low bit of the Win32 mode.
The Wine Win32 entry points translate that bit and preserve the alignment
flag on subsequent `SetErrorMode` calls. A direct NT write replaces all
four bytes.

The same update right applies to `ProcessPriorityClass`, `ProcessPriorityBoost`,
and `ProcessPagePriority`. The class record occupies two bytes. The other two
records use four-byte integers. The guest rejects realtime priority with
`STATUS_PRIVILEGE_NOT_HELD`, treats any nonzero boost value as disabled, and
accepts page priorities 1 through 5. These settings affect the guest's process
records and leave host scheduling and page priority under host control.

`NtIsProcessInJob` checks the current guest process handle for query access.
A null job handle reports `STATUS_PROCESS_NOT_IN_JOB`. The worker's host job
remains private to the runtime. A non-null job handle returns
`STATUS_INVALID_HANDLE`.

`NtTerminateProcess` ends the current guest when given its process
pseudohandle or a guest process handle with `PROCESS_TERMINATE`. The full
32-bit status becomes the application exit code.
The broker releases open file handles as part of session completion.

## Guest threads

`NtCreateThreadEx` starts a routine with the Win32 thread entry signature
`DWORD WINAPI routine(void*)` in the current guest through `thread_spawn`.
Pass the process pseudohandle or an open guest process handle with
`PROCESS_CREATE_THREAD`. Use `THREAD_ALL_ACCESS`, zero creation flags, zero
`ZeroBits`, and zero commit and reserve sizes to select the default stack.
Pass null or empty object attributes. An optional `PS_ATTRIBUTE_CLIENT_ID`
output returns the guest process and thread IDs. The returned handle supports
waits, exit-code queries, and close. Suspended starts, custom access masks,
and other thread creation attributes are outside this contract.

`NtYieldExecution` asks the host scheduler to yield the calling thread's
remaining time slice. It returns `STATUS_SUCCESS` or
`STATUS_NO_YIELD_PERFORMED` according to the scheduler's result.

`NtQueryInformationThread` accepts the current-thread pseudohandle or a thread
handle that is still open. `ThreadBasicInformation` returns the guest IDs, exit
status, affinity, and priority. A running thread reports `STATUS_PENDING`.
The TEB address is available for the calling thread. A query for another
thread returns a null TEB address. The current priority follows the guest
process priority class, with a normal relative thread priority.
`ThreadGroupInformation` returns mask 1 in group 0.
`ThreadIdealProcessorEx` reports processor 0 in that group. Each class
requires its exact record size and reports the number of bytes on success.

`NtSetInformationThread(ThreadAffinityMask)` accepts mask 1.
`ThreadGroupInformation` accepts mask 1 or the default mask 0 in group 0
with zero reserved fields. The effective guest affinity remains mask 1.
Affinity settings apply to the guest topology only.

## Guest system and memory

`NtQuerySystemInformation` accepts `SystemBasicInformation`,
`SystemCpuInformation`, and `SystemPerformanceInformation` with exact structure
lengths. The guest reports one logical processor, an unknown native processor
architecture, and 4 KiB host pages. The address range follows the guest pointer
width. The memory fields describe the commitment quota, committed pages, and
the remaining quota. `PeakCommitment` reports the maximum charge to guest
mappings over the session in pages. Other performance and VM counters are zero.

`NtQuerySystemInformation` also accepts `SystemLogicalProcessorInformation`
and `SystemNumaProcessorMap`. `NtQuerySystemInformationEx` accepts
`SystemLogicalProcessorInformationEx` and `SystemCpuSetInformation`.
They describe one guest processor in group 0 and NUMA node 0. The topology
includes one core and one processor package. The extended query supports
these relationships and `RelationAll`. A short topology buffer reports the
required size. The CPU set query accepts the current process pseudohandle or
a null process handle.

`NtGetCurrentProcessorNumber` returns processor 0.
`NtGetCurrentProcessorNumberEx` also returns processor 0. Its optional
`PROCESSOR_NUMBER` result reports processor 0 in group 0.

`NtQuerySystemInformation(SystemProcessorPerformanceInformation)` returns one
processor record. Its kernel and user times come from the current worker's
process accounting, in 100 ns units. Idle time and the other counters are zero.
`SystemProcessorIdleCycleTimeInformation` returns one zero-valued 64-bit
counter. The extended query takes a 16-bit group ID and accepts group 0.
Both idle-cycle forms report the required size on short buffers, and preserve
any trailing space in a larger buffer.

## Guest virtual memory

The native virtual memory coverage below applies to wasm64. wasm32 uses
standard linear memory and supports automatic read-write allocation, release
for reuse, query and checked copies. Fixed placement, separate commitment,
page protection, decommit, reset, locking and section mappings are unsupported.
See [execution modes](execution-modes.md).

These APIs operate in the current guest address space. Pass the current process
pseudohandle or a guest process handle with `PROCESS_VM_OPERATION` for
allocation, release, protection, and prefetch, or
`PROCESS_QUERY_LIMITED_INFORMATION` for queries.
Reservation bases use 64 KiB alignment. Commit, decommit, and protection use
4 KiB host pages.

| API | Supported mode |
| --- | --- |
| `NtAllocateVirtualMemory` | Use zero `ZeroBits`. Reserve with `MEM_RESERVE` and `PAGE_NOACCESS` or `PAGE_READWRITE`. Commit with `PAGE_READWRITE`. A null base with `MEM_COMMIT` also reserves the allocation. An explicit base with `MEM_COMMIT` alone must name a range within a single live reservation. Newly committed pages are zeroed. Already committed pages keep their contents. |
| `NtAllocateVirtualMemoryEx` | Same allocation modes with a null extended-parameter array and zero count. |
| `NtFreeVirtualMemory` | Use `MEM_DECOMMIT` for a page-rounded range within one reservation, or pass the allocation base and zero size to decommit the whole reservation. Use `MEM_RELEASE` with the exact allocation base and zero size to free the reservation. |
| `NtProtectVirtualMemory` | Change a committed range to a data page protection and return the previous protection of its first page. |
| `NtLockVirtualMemory`, `NtUnlockVirtualMemory` | Pin or unpin committed, readable guest pages in the worker's process working set. Use flags `1`. The range is page-rounded on success. A repeated lock can return `STATUS_WAS_LOCKED`. |
| `NtQueryVirtualMemory` | `MemoryBasicInformation` returns a run of pages with the same allocation and state. `MemoryRegionInformation` returns the entire live allocation and the sum of its committed pages, even when the queried page is reserved. |
| `NtSetInformationVirtualMemory` | `VmPrefetchInformation` validates a nonempty array of ranges and accepts flags 0 or 1. Prefetch is advisory. |
| `NtReadVirtualMemory`, `NtWriteVirtualMemory` | Copy between guest ranges with `PROCESS_VM_READ` or `PROCESS_VM_WRITE`, respectively. Both full ranges must be accessible. If either is inaccessible, return `STATUS_PARTIAL_COPY`, report zero bytes, and preserve the destination. |
| `NtFlushInstructionCache` | Accept a current guest process handle and succeed without a host cache operation. Guest mappings hold data, and the AOT image is separate. |

`NtAllocateVirtualMemory` also accepts `MEM_RESET` with `PAGE_READWRITE` or
`PAGE_NOACCESS` for a nonempty, page-aligned subrange of a live allocation.
The kernel can discard the contents and preserves reservation and commit state.
The Win32 `DiscardVirtualMemory` contract additionally requires all pages in
the range to be committed.

`MemoryRegionInformation` accepts a buffer through the end of `RegionSize`.
It writes any remaining fields that fit in full and returns the bytes written.
The partition ID, node preference, and region flags are zero for guest
allocations. Addresses outside a live virtual allocation return
`STATUS_INVALID_ADDRESS` for this class.

Explicit reservations round down to a 64 KiB boundary and reject overlap with
existing reservations, the module, or heap pages. Commit charges the session
quota. Decommit keeps the address reservation and returns the backing to the
quota. Release restores a placeholder. Windows page protections apply to
ordinary WASM loads and stores.

## Guest sections

| API | Supported mode |
| --- | --- |
| `NtCreateSection`, `NtCreateSectionEx` | Create an unnamed `SEC_COMMIT` section backed by the page file or by an open file with read access. File-backed sections accept `PAGE_READONLY` or `PAGE_WRITECOPY`. The `Ex` form takes a null extended-parameter array and zero count. |
| `NtQuerySection` | `SectionBasicInformation` reports a null base, `SEC_COMMIT` and a page-rounded size for anonymous sections, or `SEC_FILE` and the exact size for file-backed sections. Requires `SECTION_QUERY`. `SectionImageInformation` reports `STATUS_SECTION_NOT_IMAGE` after checking the buffer size and handle rights. |
| `NtMapViewOfSection`, `NtMapViewOfSectionEx` | Map a view in the current guest. Offsets use 64 KiB alignment. A zero view size maps through the end of the section. The `Ex` form takes zero flags, a null extended-parameter array, and zero count. |
| `NtFlushVirtualMemory` | Flush a range in a live file view of the current guest. A zero size selects the remainder of the view. Anonymous views return `STATUS_NOT_MAPPED_DATA`. |
| `NtUnmapViewOfSection`, `NtUnmapViewOfSectionEx` | Release a guest view. The `Ex` form takes zero flags. |

Multiple views share backing pages until a write makes a private copy of a
page in a `PAGE_WRITECOPY` view. A view stays valid after `NtClose` releases
its section handle. The broker grants file-backed sections to the worker with
map-read access. See [shared mappings](win32-sdk.md#shared-mappings) for view
protections and quotas.

## Clocks

The guest also implements `NtQuerySystemTime`, `NtQueryPerformanceCounter`,
`NtGetTickCount`, `NtDelayExecution`, and `NtQuerySystemInformation` for
`SystemTimeAdjustmentInformation`. The worker gets UTC time, uptime,
and the monotonic counter from Windows through NTDLL. The counter reports
its tick rate and accepts a null frequency output. `NtGetTickCount` returns
the low 32 bits of uptime in whole milliseconds.

The Windows worker reads `KUSER_SHARED_DATA.InterruptTimeBias` to subtract
system sleep from precise interrupt time. It repeats the sample if the bias
changes while it reads the clock.
[Windows shared clock data](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-kuser_shared_data)

`NtDelayExecution` accepts NT relative intervals and absolute UTC deadlines.
A null interval waits until the session deadline. The worker uses a native
nonalertable wait. The guest has no APC queue, so `SleepEx` has no APC
completion path.

The clock adjustment query accepts the 12-byte standard layout and the
24-byte precise layout. Other lengths report an NT length mismatch.
`GetSystemTimeAdjustmentPrecise` uses the Windows signature. Declare it
explicitly when compiling with the pinned Wine headers.

`NtQuerySystemInformation` accepts `SystemCurrentTimeZoneInformation` and
`SystemDynamicTimeZoneInformation`. These classes return the host's current
rules and system names, which can be indirect resource strings. They accept
larger buffers and report the record size on success or length mismatch.
The corresponding `RtlQueryTimeZoneInformation` and
`RtlQueryDynamicTimeZoneInformation` calls use these classes.

## WINE compilation

The build copies the complete pinned `dlls/kernelbase/file.c`,
`dlls/kernelbase/volume.c`, `dlls/kernelbase/memory.c`,
`dlls/kernelbase/process.c`, and `dlls/kernelbase/sync.c` into the build tree
with `kernelbase.h`. The build applies the patches in `patches/wine` by name.
The architecture patch supplies Wasm context and TEB declarations. The
declarations patch supplies Win32 and NT types and prototypes missing from
the pinned headers.

The export patch omits the Wine definitions that WANI implements in
`guest`. These functions use WANI's process state, guest clocks, object
namespace, VM manager, or directory grants. Wine still supplies the narrow
wrappers for compressed file size, drive type, and final path queries, and
the wrappers for the temporary path APIs.

The file and environment patches retain fixes to Wine's algorithms and NT
class dispatch. File changes cover search cleanup without SEH, counted
rename validation, and file information classes. Environment changes cover
buffer lengths, allocation errors, and the OEM code page for environment
snapshots. The metadata patch keeps the single broker request for a file
summary or a paired volume query.

WIDL generates COM headers from the pinned Wine IDL files. The
`guest/wine-platform.h` preinclude declares the UTF-16 CRT interface expected
by WINE and selects Windows NT version semantics. WINE's debug trace and warning
messages are disabled with its own build switches.

When updating Wine, check the upstream implementations for the file and
environment fixes and the upstream headers for the added declarations.
Drop each hunk when upstream supplies the same behavior. Keep guest policy
in `guest` and use the export patch only to select the implementation.
Build and run the SDK tests for both address widths after updating the pin.

Clang compiles each complete translation unit to an object. The guest archive
contains those objects, the NT adapters, startup, last-error accessors, memory primitives,
heap and critical section support, and thread entry points. The WASM linker discards unreachable functions. A reachable function
with a missing dependency fails to link.

The tested Win32 additions are `GetFileSizeEx`, `GetFileType`, `GetFileTime`,
`GetFileInformationByHandleEx` for the listed classes, `GetFileAttributesW`, `GetFileAttributesExW`,
`SetFilePointerEx`, `SetEndOfFile`, and `FlushFileBuffers`. These execute WINE's
original implementations through the guest NT layer.

| Operation | Win32 entry or mode | Guest NT path | WANI service |
| --- | --- | --- | --- |
| Open an existing directory | `CreateFileW` with `FILE_FLAG_BACKUP_SEMANTICS` and either listing access, attribute-read access, or zero desired access | `NtCreateFile` | `open` in listing or directory metadata mode |
| Create a directory | `CreateDirectoryW` | Synchronous `NtCreateFile` with `FILE_CREATE` and `FILE_DIRECTORY_FILE` | `open` in directory creation mode |
| Read or change the current directory | `GetCurrentDirectoryW` and `SetCurrentDirectoryW` | Guest RTL directory functions and `NtOpenFile` for validation | `open` in directory mode for validation |
| Expand a guest path and open a file | `GetFullPathNameW` and `CreateFile2` | Guest `RtlGetFullPathName_U` and existing `NtCreateFile` modes | `open` for file access |
| Use narrow file names | `CreateFileA`, `CreateDirectoryA`, `GetFileAttributesA`, `GetFileAttributesExA`, `FindFirstFileA`, `FindFirstFileExA`, `FindNextFileA`, `GetCurrentDirectoryA`, `SetCurrentDirectoryA`, and `GetFullPathNameA` | Guest `Rtl*` ANSI, OEM, and UTF-16 adapters, then the same guest NT paths as the wide entry points | `text_convert` and the existing file services |
| Compare UTF-16 strings | `CompareStringOrdinal` | Guest `RtlCompareUnicodeString` also supports counted strings | `text_compare` |
| Convert multibyte text | `MultiByteToWideChar` and `WideCharToMultiByte` for UTF-8, ANSI, and OEM | Guest Win32 adapters and native NTDLL conversion routines | `text_convert` |
| Read or update the process environment | Wide and ANSI variable get, set, expansion, snapshot and free, plus wide block replacement | Guest RTL environment routines and guest process parameters | `environment_get` for launch grants, guest linear memory, `text_compare` for names, and `text_convert` for encoding |
| Read the original command line | `GetCommandLineW` and `GetCommandLineA` | The wide command line is available through `NtQueryInformationProcess(ProcessCommandLineInformation)` | `arguments_size`, `arguments_get`, and `text_convert` for the ANSI copy |
| Read or replace the standard-handle bindings | `GetStdHandle`, `SetStdHandle`, `SetStdHandleEx`, `GetStartupInfoW`, and `GetStartupInfoA` | Guest process parameters hold the slots. The open handles keep their own rights and lifetimes | `stream_kind` checks the initial input grant |
| Read or set process error mode | `GetErrorMode` and `SetErrorMode` | `NtQueryInformationProcess` and `NtSetInformationProcess` with `ProcessDefaultHardErrorMode` | Guest process state |
| Query an object's identity | `GetFileInformationByHandleEx` with `FileIdInfo` | `NtQueryInformationFile` with `FileIdInformation` | `file_query` with the identity selector |
| Query combined handle metadata | `GetFileInformationByHandle` and `GetFileInformationByHandleEx(FileNameInfo)` | Batched guest file and volume summary, or guest-local `FileNameInformation` | `file_query` with the summary and volume serial |
| Query volume and filesystem attributes | `GetVolumeInformationByHandleW` | Guest volume and filesystem queries, batched when both outputs are requested | `volume_query` with volume, filesystem, or combined attributes |
| Query volume attributes by root path | `GetVolumeInformationW` and `GetVolumeInformationA` | Metadata-only `NtOpenFile`, then the same volume queries | `open` in directory metadata mode and `volume_query` |
| Query volume capacity | `GetDiskFreeSpaceW/A` and `GetDiskFreeSpaceExW/A` | Metadata-only `NtOpenFile`, then `NtQueryVolumeInformationFile` with `FileFsSizeInformation` or `FileFsFullSizeInformation`, respectively | `open` in directory metadata mode and `volume_query` with the corresponding space selector |
| Query detailed volume usage | `GetDiskSpaceInformationW/A` | Metadata-only `NtOpenFile`, then `NtQueryVolumeInformationFile(FileFsFullSizeInformationEx)` | `open` in directory metadata mode and `volume_query` with the usage selector |
| Discover granted drives | `GetLogicalDrives` and `GetLogicalDriveStringsW/A` | `NtOpenDirectoryObject` and `NtQueryDirectoryObject` | Guest drive aliases |
| Query a granted DOS device | `QueryDosDeviceW` with a drive alias or null for the list | `NtOpenSymbolicLinkObject` and `NtQuerySymbolicLinkObject`, or the DOS directory query | Guest drive aliases |
| Classify a granted drive | `GetDriveTypeW/A` | Metadata-only `NtOpenFile`, then `NtQueryVolumeInformationFile(FileFsDeviceInformation)` | `open` and `volume_query` with the device selector |
| Find the guest drive for a path | `GetVolumePathNameW/A` | Guest DOS path conversion and `NtQueryAttributesFile` on the grant root | `path_info` |
| Query a handle's path | `GetFinalPathNameByHandleW/A` with `VOLUME_NAME_DOS`, `VOLUME_NAME_NT`, or `VOLUME_NAME_NONE`, and `GetFileInformationByHandleEx(FileNormalizedNameInfo)` | `ObjectNameInformation` for the opened spelling, the normalized name query for filesystem spelling, and DOS device links for the NT prefix | Guest handle state and `file_name` |
| Open a file for metadata under either grant | `CreateFileW` with zero access and `OPEN_EXISTING` | `NtCreateFile` with synchronous attribute-read access | `open` in metadata mode |
| Read and write a new output file | `CreateFileW` or `CreateFile2` with both generic access bits and `CREATE_NEW` | `NtCreateFile` with `FILE_CREATE`, then synchronous read and write | `open` in read-write creation mode, `read`, and `write` |
| Transfer data at an explicit offset on a synchronous file | `ReadFile` and `WriteFile` with `OVERLAPPED` and a null event, `GetOverlappedResult`, and `GetOverlappedResultEx` | `NtReadFile` and `NtWriteFile` complete the status block inline. `NtWaitForSingleObject` reports the idle handle as signaled | `read` and `write` for data and guest handle state for the wait |
| Append to a newly created output | `CreateFileW/A` or `CreateFile2` with `FILE_APPEND_DATA` and optional `GENERIC_READ` | `NtCreateFile` with append-only access, then `NtWriteFile` at EOF | `open` with append access and the existing `write` |
| Open, create, or truncate an output file | `CreateFileW/A` or `CreateFile2` with the selected disposition | `NtCreateFile` under the output grant | `open` in the corresponding output mode |
| Copy an ordinary file to the output grant | `CopyFileW/A`, `CopyFileExW/A`, or `CopyFile2`, with progress and cancellation on the extended calls | `NtCopyFileChunk` for copies without progress or cancellation. Calls with either use synchronous reads and writes and can set file disposition | `file_copy_range` or `read` and `write`, plus metadata services |
| Duplicate or move a file or directory handle | `DuplicateHandle` with `DUPLICATE_SAME_ACCESS` and optional `DUPLICATE_CLOSE_SOURCE` | `NtDuplicateObject` validates process rights and shares the open file state | `file_duplicate` and `close` |
| Convert the current process pseudohandle to a regular handle | `DuplicateHandle` with `GetCurrentProcess()` as the source handle | `NtDuplicateObject` creates a guest process handle with the selected access | Guest handle state |
| Compare two handles | `CompareObjectHandles` | `NtCompareObjects` compares the identity of the objects referenced by the handles | Guest handle state |
| Reopen the same ordinary file | `ReOpenFile` for data-read or metadata access | `NtCreateFile` with an empty name relative to a file handle | `file_reopen` with the original handle as authority for reading outputs |
| Select ordinary file I/O flags | `CreateFileW/A`, `CreateFile2`, and `ReOpenFile` with write-through, sequential-scan, or random-access flags | `NtCreateFile` with the corresponding I/O options | Existing `open` and `file_reopen` with I/O flags |
| Inspect or update handle attributes | `GetHandleInformation` and `SetHandleInformation` | `NtQueryObject` and `NtSetInformationObject` with `ObjectHandleFlagInformation` | Guest handle state |
| Query the current process | `GetCurrentProcessId`, `GetProcessId`, `GetExitCodeProcess`, and `GetProcessHandleCount` | `NtQueryInformationProcess` with `ProcessBasicInformation` or `ProcessHandleCount`, plus the guest TEB | `process_id` and guest handle state |
| Open the current guest process | `OpenProcess` with the value from `GetCurrentProcessId` | `NtOpenProcess` validates the ID and requested access | Guest handle state |
| Start a guest thread | `CreateThread`, `CreateRemoteThread`, and `CreateRemoteThreadEx` in the current guest process | `NtCreateThreadEx` with default stack, immediate start, and optional client ID | `thread_spawn` |
| Yield the calling thread | `SwitchToThread` | `NtYieldExecution` reports the scheduler's result | `thread_yield` |
| Query guest thread identity, status, and topology | `GetThreadId`, `GetProcessIdOfThread`, `GetExitCodeThread`, `GetThreadPriority`, `GetThreadGroupAffinity`, and `GetThreadIdealProcessorEx` | `NtQueryInformationThread` with basic, group, or ideal processor information | `thread_exit_code` and guest topology |
| Select the sole guest processor | `SetThreadAffinityMask` and `SetThreadGroupAffinity` | `NtSetInformationThread` validates the mask and group | Guest topology |
| Query the current guest session ID | `ProcessIdToSessionId` | Guest PEB, also available through `NtQueryInformationProcess(ProcessSessionInformation)` | Guest process state |
| Read current process times | `GetProcessTimes` | `NtQueryInformationProcess` with `ProcessTimes` | `process_times` |
| Read current process CPU cycles | `QueryProcessCycleTime` | `NtQueryInformationProcess` with `ProcessCycleTime` | `process_cycles` |
| Query and set guest process priorities | `GetPriorityClass`, `SetPriorityClass`, `GetProcessPriorityBoost`, `SetProcessPriorityBoost`, and `SetProcessInformation(ProcessMemoryPriority)` | `NtQueryInformationProcess` and `NtSetInformationProcess` with `ProcessPriorityClass`, `ProcessPriorityBoost`, and `ProcessPagePriority` | Guest process state |
| Query WOW64 state and guest job membership | `IsWow64Process` and `IsProcessInJob` with a null job handle | `NtQueryInformationProcess(ProcessWow64Information)` and `NtIsProcessInJob` | Guest process state |
| Query process I/O counters and affinity | `GetProcessIoCounters` and `GetProcessAffinityMask` | `NtQueryInformationProcess` with `ProcessIoCounters` and `ProcessAffinityMask` | Guest I/O accounting and processor topology |
| Query guest system and memory limits | `GetSystemInfo` and `GlobalMemoryStatusEx` | `NtQuerySystemInformation` with `SystemBasicInformation`, `SystemCpuInformation`, or `SystemPerformanceInformation`, plus `NtQueryInformationProcess(ProcessVmCounters)` | `memory_usage` |
| Reserve, commit, query, decommit, or release guest pages | `VirtualAlloc`, `VirtualAllocEx`, `VirtualAlloc2`, `VirtualQuery`, `VirtualQueryEx`, `VirtualFree`, and `VirtualFreeEx` | `NtAllocateVirtualMemory`, `NtAllocateVirtualMemoryEx`, `NtQueryVirtualMemory`, and `NtFreeVirtualMemory` | Guest linear memory |
| Query an entire virtual allocation | `QueryVirtualMemoryInformation(MemoryRegionInfo)` | `NtQueryVirtualMemory(MemoryRegionInformation)` | Guest linear memory |
| Pin or unpin pages | `VirtualLock` and `VirtualUnlock` | `NtLockVirtualMemory` and `NtUnlockVirtualMemory` with `PROCESS_VM_OPERATION` | `vm_pin` |
| Copy current-process memory | `ReadProcessMemory` and `WriteProcessMemory` | `NtReadVirtualMemory` and `NtWriteVirtualMemory` with guest process rights | `vm_copy` |
| Request instruction-cache synchronization | `FlushInstructionCache` | `NtFlushInstructionCache` validates the guest process handle | Guest-local success for the AOT runtime |
| Flush a mapped view | `FlushViewOfFile` | `NtFlushVirtualMemory` checks the view range and reports anonymous views to Wine as `STATUS_NOT_MAPPED_DATA` | `view_flush` |
| Prefetch guest memory or discard committed contents | `PrefetchVirtualMemory` and `DiscardVirtualMemory` | `NtSetInformationVirtualMemory(VmPrefetchInformation)` and the guest reset operation | Guest linear memory |
| Query guest processor topology | `GetLogicalProcessorInformation`, `GetLogicalProcessorInformationEx`, `GetNumaHighestNodeNumber`, `GetNumaNodeProcessorMaskEx`, and `GetSystemCpuSetInformation` | `NtQuerySystemInformation` and `NtQuerySystemInformationEx` with topology and CPU set classes | Guest-local topology |
| Read the current guest processor number | `GetCurrentProcessorNumber` and `GetCurrentProcessorNumberEx` | `NtGetCurrentProcessorNumber` and `NtGetCurrentProcessorNumberEx` report processor 0 in group 0 | Guest-local topology |
| Read CPU accounting for the guest topology | `GetSystemTimes`, `QueryIdleProcessorCycleTime`, and `QueryIdleProcessorCycleTimeEx` | Processor performance and idle cycle classes of `NtQuerySystemInformation` and `NtQuerySystemInformationEx` | `process_times` and guest-local idle counters |
| Exit the current process | `ExitProcess` and `TerminateProcess` on the current process | `RtlExitUserProcess` and `NtTerminateProcess` | `process_exit` |
| Create a disposable output file | `CreateFileW` or `CreateFile2` with `CREATE_NEW` and `FILE_FLAG_DELETE_ON_CLOSE` | `NtCreateFile` with `FILE_CREATE` and `FILE_DELETE_ON_CLOSE` | `open` with the delete-on-close option |
| Mark or unmark a new output for deletion | `SetFileInformationByHandle` with `FileDispositionInfo` or `FileDispositionInfoEx` | `NtSetInformationFile` with either disposition class. The extended class also accepts delete with POSIX semantics | `open` with delete access and `file_delete_pending` |
| Rename or remove an object in the output grant | `MoveFileW/A`, `MoveFileExW/A` with optional replacement, `DeleteFileW/A`, and `RemoveDirectoryW/A` | `NtOpenFile` or `NtCreateFile` with delete access, followed by rename, disposition, or close | `open`, `file_rename`, and `file_delete_pending` |
| Locate temporary output or reserve a filename | `GetTempPathW/A`, `GetTempPath2W/A`, and `GetTempFileNameW/A` | Guest environment and path resolution, `NtQueryAttributesFile`, `NtGetTickCount` and `NtCreateFile` for automatic names | Existing clock, text, and file services |
| Query attributes by path | `GetFileAttributesW` and `GetFileAttributesExW` | `NtQueryAttributesFile` and `NtQueryFullAttributesFile` | `path_info` |
| Query stat or case sensitivity by path | `GetFileInformationByName` with `FileStatByNameInfo`, `FileStatBasicByNameInfo`, `FileStatLxByNameInfo`, or `FileCaseSensitiveByNameInfo` | `NtQueryInformationByName` | `path_info` with the stat, LX stat, or case sensitivity selector |
| Query case sensitivity by handle | `GetFileInformationByHandleEx(FileCaseSensitiveInfo)` | `NtQueryInformationFile(FileCaseSensitiveInformation)` | `file_query` with the case sensitivity selector |
| Query storage attributes | `GetFileInformationByHandleEx` with `FileAlignmentInfo` or `FileCompressionInfo` | `NtQueryInformationFile` with the corresponding file information class | `file_query` with the alignment or compression selector |
| Query stored size by path | `GetCompressedFileSizeW/A` | Grant-relative path lookup with host `FileCompressionInformation` | `path_info` with the compression selector |
| Query sector sizes and alignment | `GetFileInformationByHandleEx(FileStorageInfo)` | `NtQueryVolumeInformationFile(FileFsSectorSizeInformation)` | `volume_query` with the sectors selector |
| Query the default data stream | `GetFileInformationByHandleEx(FileStreamInfo)` | `NtQueryInformationFile(FileStreamInformation)` | `file_query` with the basic selector |
| Query the remote protocol | `GetFileInformationByHandleEx(FileRemoteProtocolInfo)` | `NtQueryInformationFile(FileRemoteProtocolInformation)` reports the local disk result | Guest device description |
| Set output-file timestamps or suppress automatic updates | `SetFileTime` | `NtSetInformationFile` with the timestamp subset of `FileBasicInformation` | `file_set_basic` |
| Set metadata by handle | `SetFileInformationByHandle` with `FileEndOfFileInfo` or `FileBasicInfo` | `NtSetInformationFile` with `FileEndOfFileInformation` or `FileBasicInformation` | `resize` and `file_set_basic` |
| Set an I/O priority hint | `SetFileInformationByHandle(FileIoPriorityHintInfo)` | `NtSetInformationFile(FileIoPriorityHintInformation)` | Guest open state |
| Reserve or release file allocation | `SetFileInformationByHandle(FileAllocationInfo)` | `NtSetInformationFile(FileAllocationInformation)` | `file_allocate` |
| Change sparse allocation or zero a byte range | `DeviceIoControl(FSCTL_SET_SPARSE)` and `DeviceIoControl(FSCTL_SET_ZERO_DATA)` | Synchronous `NtFsControlFile` on a writable output handle | `file_set_sparse` and `file_zero_range` |
| Query compression format | `DeviceIoControl(FSCTL_GET_COMPRESSION)` with a two-byte result buffer | Synchronous `NtFsControlFile` on a granted handle | Existing `file_query` with the compression selector |
| Query allocated byte ranges | `DeviceIoControl(FSCTL_QUERY_ALLOCATED_RANGES)` with an offset and length | Synchronous `NtFsControlFile` on an ordinary file with data read access | `file_allocated_ranges` |
| Read redirected standard input | `GetStdHandle` and `ReadFile` | Sequential `NtReadFile` on the guest standard input handle | `stream_read` |
| Query the size of redirected disk input | `GetFileSize`, `GetFileSizeEx`, and `GetFileInformationByHandleEx(FileStandardInfo)` | `NtQueryInformationFile(FileStandardInformation)` on the live standard input handle | `file_query` with the disk stdin selector |
| Identify a standard stream | `GetFileType` | `NtQueryVolumeInformationFile(FileFsDeviceInformation)` | `stream_kind` |
| Query and write to a console output stream | `GetConsoleMode`, `GetConsoleOutputCP`, and `WriteConsoleW/A` | Guest standard stream handles | `terminal_query` and `terminal_write` |
| Query console screen state | `GetConsoleScreenBufferInfo`, `GetConsoleScreenBufferInfoEx`, `GetConsoleCursorInfo`, and `GetLargestConsoleWindowSize` | Inherited console output handles | Fixed screen, cursor, and window records through `terminal_query` |
| Read from a console input stream | `GetConsoleMode`, `GetConsoleCP`, `ReadConsoleW/A`, and `ReadFile` | Guest standard input handle with the explicit console input grant | `terminal_query`, `terminal_read`, and `stream_read` |
| Inspect or consume console input events | `GetNumberOfConsoleInputEvents`, `PeekConsoleInputW/A`, and `ReadConsoleInputW/A` | The same granted input handle | `terminal_query` and `terminal_read` with event selectors |
| Enumerate with file IDs | `GetFileInformationByHandleEx` with ID-both or ID-extended directory classes | `NtQueryDirectoryFile` with the corresponding NT class | `directory_query` |
| Flush file buffers | `FlushFileBuffers` | `NtFlushBuffersFile` for a full flush. Direct `NtFlushBuffersFileEx` callers can select the cache scope | `file_flush` |
| Cancel I/O on an idle handle | `CancelIo` and `CancelIoEx` | `NtCancelIoFile` and `NtCancelIoFileEx` validate the handle and report that there is no pending I/O to cancel | Guest handle state |
| Lock and unlock a file range | `LockFile`, `UnlockFile`, and the `Ex` variants with immediate locking and no event | `NtLockFile` and `NtUnlockFile` | `file_lock` |
| Read UTC time | `GetSystemTimeAsFileTime` and `GetSystemTimePreciseAsFileTime` | `NtQuerySystemTime` and `RtlGetSystemTimePrecise` | `clock_read` |
| Convert UTC calendar fields | `GetSystemTime`, `FileTimeToSystemTime`, and `SystemTimeToFileTime` | `NtQuerySystemTime` for the current time, plus guest `RtlTimeToTimeFields` and `RtlTimeFieldsToTime` | `clock_read` for the current time |
| Convert to or from local time | `GetLocalTime`, `FileTimeToLocalFileTime`, and `LocalFileTimeToFileTime` | `RtlSystemTimeToLocalTime` and `RtlLocalTimeToSystemTime` | `clock_convert` |
| Read a monotonic counter or its frequency | `QueryPerformanceCounter` and `QueryPerformanceFrequency` | `NtQueryPerformanceCounter` | `clock_read` |
| Read uptime | `GetTickCount`, `GetTickCount64`, `QueryInterruptTime`, and `QueryInterruptTimePrecise` | Guest clock adapters and `NtGetTickCount` | `clock_read` in uptime mode |
| Read uptime excluding system sleep | `QueryUnbiasedInterruptTime` and `QueryUnbiasedInterruptTimePrecise` | Guest clock adapters | `clock_read` in standard or precise active uptime mode |
| Delay execution | `Sleep` and `SleepEx` | `NtDelayExecution` | `clock_wait` |
| Read clock adjustment parameters | `GetSystemTimeAdjustment` and `GetSystemTimeAdjustmentPrecise` | `NtQuerySystemInformation(SystemTimeAdjustmentInformation)` | `clock_adjustment` |
| Read the current time zone and its active rule | `GetTimeZoneInformation` and `GetDynamicTimeZoneInformation` | System records through `NtQuerySystemInformation` classes 44 and 102, and localized names through the host's display query | `clock_zone` |
| Enumerate time zones and inspect dated rules | `EnumDynamicTimeZoneInformation`, `GetTimeZoneInformationForYear`, and `GetDynamicTimeZoneInformationEffectiveYears` | Guest rule records and host time zone catalog in the broker | `clock_zone_lookup` |
| Convert calendar dates using standard or dynamic time zone rules | `SystemTimeToTzSpecificLocalTime`, `TzSpecificLocalTimeToSystemTime`, and their `Ex` variants | Guest date and rule records, with Windows calendar conversion in the broker | `clock_calendar` |
| Manage guest heap allocations | `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapSize`, and `HeapFree` | `RtlAllocateHeap`, `RtlReAllocateHeap`, `RtlSizeHeap`, and `RtlFreeHeap` | Guest linear memory |
| Create and destroy private heaps | `HeapCreate` and `HeapDestroy` | `RtlCreateHeap` and `RtlDestroyHeap` | Guest linear memory |
| Enumerate and inspect guest heaps | `GetProcessHeaps`, `HeapValidate`, and `HeapQueryInformation(HeapCompatibilityInformation)` | `RtlGetProcessHeaps`, `RtlValidateHeap`, and `RtlQueryHeapInformation` | Guest linear memory |
| Fill a buffer with system-generated random bytes | `BCryptGenRandom` in system RNG mode, `RtlGenRandom`, and `ProcessPrng` | Guest RNG adapters and Wine's `ProcessPrng` | `random_bytes` |

## Verification

`tests/file-operations.c` builds unchanged for native Windows and WASM. It checks
wide and narrow file paths, size and metadata, seeks relative to the beginning/current position/EOF,
negative seeks, explicit-offset transfers with completion records, short reads,
EOF, overwrites inside newly created files, truncation, extension, flush, and
stale handles. The host compares resulting
files against both native output and independently specified bytes. The same
test checks virtual memory alignment, range boundaries, reservation and
commit states, decommit, and release. The WASM run also checks the quota and
fixed-address reservations beyond the current backing.
The directory suite compares the encoded names returned by Wine's narrow
enumeration functions with native Windows in both ANSI and OEM modes.
It compares the filesystem name, flags, and maximum name length returned on
open file and directory handles. It also compares file IDs, directory case
flags, and short-buffer results for the stat and case sensitivity queries. A
guest policy test checks that by-name lookup rejects a junction to a location
outside the grant and preserves the output buffer.
The direct NT directory test runs on native Windows, wasm32, and wasm64. It
checks that queries with `SL_NO_CURSOR_UPDATE` preserve the captured mask and
cursor position shared by duplicate handles.

`tests/nt-files.c` calls real NTDLL exports in the native run and guest NT
functions in the WASM run. It checks direct opens, attribute queries, explicit
offsets, both position sentinels, append, short buffers, failure preservation,
and handle lifetime. `tests/files.cpp` checks broker authority and both sides of
the resize quota, including attempts to reclaim quota by shrinking a file.
The runtime test checks the metadata import's memory boundary and preservation
of result buffers after ordinary operation errors.

## Coverage audit

Track coverage by operation family, including the public entry points, the
guest NT parameter modes, and the PAL capability. A passing test for one mode
establishes coverage for that mode. To assess general use, check complete
workflows that combine the families, using independent programs as test cases.
The [`wani_v4` contract](runtime-design.md#internal-guest-abi) lists 74
function imports. One PAL operation can serve several NT entry points or
parameter modes, so the remaining NT export count gives no estimate of the
number of PAL operations needed.

| Family | Current evidence | Gaps to check |
| --- | --- | --- |
| File and directory access | Native and WASM tests cover synchronous I/O, output creation and truncation, rename with optional replacement, deletion of files and empty directories by path, and synchronous copy with progress and cancellation. The broker suite also checks grant boundaries and rejects writable opens of existing hard-linked files | Asynchronous I/O, `ReplaceFile` backup and metadata merge semantics |
| File and volume metadata | Native and WASM tests cover sizes, file identity, combined handle information, stat, LX stat, and case sensitivity by handle and path, guest-visible names, alignment, compression details and stored size by path, filesystem attributes by handle and volume root, volume device information, drive type, volume capacity, and output attribute and timestamp updates. The directory suite checks DOS device queries and reopening a file by its NT path | Volume GUID paths and other metadata updates |
| Startup and streams | Native and WASM tests cover wide, ANSI, and NT command-line queries, changing standard-handle bindings and redirecting through an ordinary file, explicit startup environment values, wide and ANSI environment variables, snapshots, expansion, exit status, and file access relative to the current directory. The WASM stream suite checks console modes, text I/O, input grants, event queue behavior, deadlines for blocked reads, and screen state queries through ConPTY | Console mode changes and screen-buffer updates |
| Clocks | Native and WASM tests cover UTC reads, Gregorian calendar conversion, date conversion across a daylight transition and a historical rule change, monotonic counters, millisecond ticks, interrupt time, standard and precise active uptime, clock adjustments, time zone enumeration, annual rules, and relative and absolute delays | Precise active uptime across system suspend and resume |
| Entropy | Native and WASM tests cover the system RNG wrappers, requests that span multiple PAL transfers, and argument errors. Direct PAL tests check the end of guest memory | Named or custom cryptographic providers |
| Memory and runtime support | Native and WASM tests cover process and private heaps, page reservation, commit, decommit, memory queries, release, and current-process memory transfers. WASM tests cover inaccessible ranges, protection, the session quota, reuse of released pages, anonymous section views, and read-only and copy-on-write file views | Cross-process memory transfers, partial transfers, shared writable file-backed and executable sections, C runtime coverage, and loader behavior |
| Thread and synchronization | wasm32 and wasm64 SDK tests cover NT and Win32 thread creation, scheduler yields, process access checks, timed waits, thread IDs, exit status, guest affinity, handle closure, process exit from a child thread, TEB and TLS isolation, and concurrent heap and critical section use | Suspended creation, thread times and descriptions, alertable waits, waits on multiple objects, and named synchronization objects |
| Other host objects | Native and WASM tests cover guest handle attributes and identity, same-process handle moves, current process identity and pseudohandle duplication, exit status, CPU time and cycles, process error modes, guest priority settings, job queries, and changes to the process handle count. WASM tests check the current guest CPU number against the reported topology | Registry, access to other processes, networking, and GUI require review of their resource and authority models |
