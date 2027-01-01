# Guest NT API coverage

File and directory calls operate under the configured mounts. NT handles
are guest-local IDs. Native file handles stay in the broker. The following
sections describe the implemented modes and workflows.

## Guest device profile

The following entry points provide compatibility for initialization and
environment queries. The Win32 SDK provides declarations in `wani-nt.h` for
the entries that Wine's `winternl.h` omits.

| Entry points | Guest contract |
| --- | --- |
| `NtOpenProcessToken`, `NtOpenProcessTokenEx`, `NtDuplicateToken` | Opening the guest token requires `PROCESS_QUERY_LIMITED_INFORMATION`. Creating a primary or impersonation token requires `TOKEN_DUPLICATE`. A zero access mask in `NtDuplicateToken` preserves the source handle rights. |
| `NtOpenThreadToken`, `NtOpenThreadTokenEx`, `NtQuerySecurityAttributesToken` | Thread token opens require `THREAD_QUERY_LIMITED_INFORMATION` and return `STATUS_NO_TOKEN` for a guest thread. A security attribute query with `TOKEN_QUERY` returns `STATUS_NOT_FOUND`. |
| `NtQueryInformationToken` | Require `TOKEN_QUERY`. Report the [guest registry user](registry.md#roots-and-access) as user and owner, Administrators membership, high integrity, elevation with `TokenElevationTypeDefault`, and the guest PEB session. The profile has no AppContainer or BNO isolation. The query also supports token type and statistics. Variable-size records use pointers into the caller's buffer and report the required byte count. |
| `NtQueryDefaultLocale`, `NtQueryInstallUILanguage`, `NtIsUILanguageComitted`, `NtGetMUIRegistryInfo` | Report the resolved [machine profile](machine-profile.md), with separate system and user locales and one committed initial UI language. The default is en-US. The MUI query supports a size query. |
| `NtQueryLicenseValue` | Report the profile UI language, with no disallowed language and no terminal server mode. Support size queries. Unknown names return `STATUS_OBJECT_NAME_NOT_FOUND`. |
| `NtInitializeNlsFiles`, `NtGetNlsSectionPtr` | Map packaged Wine locale, code page, case, or normalization data into a read-only guest view. Code page IDs select concrete tables independently of profile defaults. Call `NtUnmapViewOfSection` to release a view. Default ANSI and OEM code pages derive from the profile system locale, or use explicit values. |
| `NtApphelpCacheControl`, `NtManageHotPatch`, `NtManagePartition`, `NtTraceControl` | Accept AppHelp database lookup and refresh, report disabled hotpatching, report the current guest memory partition, and provide local results for the observed trace registration and discovery calls. |
| `NtCreateWnfStateName`, `NtDeleteWnfStateName`, `NtQueryWnfStateData`, `NtSetWnfProcessNotificationEvent`, `NtSubscribeWnfStateChange` | Keep WNF names, payloads, stamps, and one notification event in the current guest process. Provide fixed contents for the observed Windows feature configuration, WIL, and ETW names. A process can publish with `NtUpdateWnfStateData` and remove a subscription with `NtUnsubscribeWnfStateChange`. |

WNF accepts up to 64 created names and 4096 bytes per name. Use the implicit
scope and query the latest payload after a notification. The synthetic names
and subscriptions expire at process exit. WNF delivery descriptors and
cross-process notifications are outside this subset.

PE callers can use the matching SDK address width for NLS mappings,
`NtManageHotPatch`, and `NtManagePartition`.

The profile runs in the guest SDK. The broker and worker continue to enforce
their existing resource grants and isolation rules. The `nt_compat_wasm32`
and `nt_compat_wasm64` tests cover handle lifetime, size queries, read-only NLS
mappings, and WNF publication and notification.

## Synchronization and completion

The guest checks access on each handle. The broker authorizes object grants
and the worker waits on the host objects. See the
[object wait contract](runtime-design.md#object-waits).

| Entry points | Supported behavior |
| --- | --- |
| `NtCreateSemaphore`, `NtOpenSemaphore`, `NtQuerySemaphore`, `NtReleaseSemaphore` | Counting semaphores accept a relative family name or no name. A missing name returns `STATUS_OBJECT_NAME_NOT_FOUND`. Release returns the prior count. Overflow leaves the count unchanged. |
| `NtWaitForSingleObject`, `NtWaitForMultipleObjects` | Combine events, semaphores, timers and mutants with threads, child processes and files. WaitAny selects the first ready handle. The host commits WaitAll in one operation across the mixed set. |
| `NtSignalAndWaitForSingleObject`, `SignalObjectAndWait` | Validate both handles before setting an event, releasing a semaphore or releasing an owned mutant. The Windows worker calls `NtSignalAndWaitForSingleObject` directly. |
| `NtAllocateLocallyUniqueId` | Allocate a 64-bit identifier in the process family. The allocation counter reserves the token identifiers. |
| `NtOpenThread`, `OpenThread` | Open any live thread in the process, including suspended threads. A terminated thread remains available until the last handle closes. Check the process ID when present. A different process or unknown thread returns `STATUS_INVALID_CID`. |
| `NtTestAlert` | Dispatch pending normal APCs on the calling guest thread. `NtQueueApcThread` returns `STATUS_THREAD_IS_TERMINATING` for an exited target without consuming queue capacity. |
| `NtCancelSynchronousIoFile` | Match a pending standard input read or pipe transfer by thread and optional I/O status block. No match returns `STATUS_NOT_FOUND`. |
| `NtCreateIoCompletion`, `NtSetIoCompletion`, `NtQueryIoCompletion`, `NtRemoveIoCompletion`, `NtRemoveIoCompletionEx` | A FIFO holds 256 explicit posts or reserved packets. Dequeue supports batches and timeouts. Duplicates share the active consumer limit. Zero selects the guest processor count. Overlapped files, devices and pipes can reserve this queue and post one completion record when the request finishes. |
| `NtCreateTimer2`, `NtSetTimer2`, `NtCancelTimer2` | Relative and absolute deadlines, periodic expiry and cancellation. The Windows kernel schedules expiry. The worker rounds positive periods up to whole milliseconds. |
| `NtCreateWaitCompletionPacket`, `NtAssociateWaitCompletionPacket`, `NtCancelWaitCompletionPacket` | Register a native one-shot wait on an event, semaphore or timer. Reserve queue capacity and report immediate delivery. Cancellation can remove a queued packet. |
| `NtCreateWorkerFactory`, `NtSetInformationWorkerFactory`, `NtReleaseWorkerFactoryWorker`, `NtWorkerFactoryWorkerReady`, `NtWaitForWorkViaWorkerFactory` | Each factory retains a completion port and starts guest threads. A worker reports readiness before each batch. Close interrupts pending waits. The guest permits eight factories with up to eight workers each, subject to thread and fuel limits. |

Use `NtOpenDirectoryObject` to open `\BaseNamedObjects` or
`\Sessions\0\BaseNamedObjects` in the guest family. Pass the handle in
`OBJECT_ATTRIBUTES.RootDirectory` with a relative semaphore, event, mutant
or data section name. Request traverse access for lookups. Creation also
requires create-object access.

An IOCP consumer holds a slot after a successful dequeue. Switching ports,
waiting for more packets or exiting releases the slot. The SDK discounts
consumers during blocking address, clock, thread and object waits. It polls for
available slots and has no guarantee of waiter order.

The factory supports relative idle timeouts (class 2), binding count changes
(3), minimum and maximum worker counts (4 and 5), scheduling flags (13)
and a soft maximum (14). The guest records bindings and flags without
changing the host scheduler. Pause (6) returns `STATUS_NOT_IMPLEMENTED`.
The factory starts workers to meet the minimum and requests a replacement
when a worker exits below that minimum. Resource limits still apply.

Worker waits can return `STATUS_USER_APC` with zero entries. Pass null or a
`WANI_WORKER_FACTORY_DEFERRED_WORK` record with zero `Flags`. A message in
that record sends a guest ALPC datagram or reply before dequeue. Use matching
PE and SDK widths for messages. PE32 on the 64-bit SDK accepts an empty record.

The Win32 thread pool timer APIs use a separate limit of eight timers.
Each timer serializes callbacks on one guest thread. Disarm stops future
dispatch. Wait drains a running callback. Close requests shutdown.

### Locks and thread pool callbacks

SRW locks support shared and exclusive acquisition, try-acquire and release.
Condition variables support critical sections and both SRW modes. The
guest samples a sequence counter before it releases the lock. An address
wait checks the counter again. The guest reacquires the lock on wake or
timeout. The locks have no fairness guarantee. Ordinary unnamed waitable
timers support deadlines, periods and cancellation without timer APCs.

`CreateThreadpoolWork`, `CreateThreadpoolWait` and `CreateThreadpoolIo`
share a limit of eight registrations per guest. Pass a null callback
environment. A registration has one worker and serializes its callbacks.
A wait fires once. Call `SetThreadpoolWait` again to rearm it. Disarm
the wait and drain callbacks before closing the target.

An I/O registration binds the asynchronous handle to a private completion
port. Call `StartThreadpoolIo` once before each submission. If submission
fails without an outstanding request, call `CancelThreadpoolIo` to balance
the start. Use `CancelIoEx` to cancel the underlying I/O. Drain callbacks
before closing the registration. The association lasts until the final file,
device or pipe handle closes. Each worker consumes guest thread and fuel budgets.

### Asynchronous I/O subsystem

`guest/async.c` uses one guest worker for up to 128 outstanding requests.
Open a file, device or named pipe with `FILE_FLAG_OVERLAPPED`. Keep all
input and output buffers, nested descriptors and the `OVERLAPPED` alive
until completion. Use a distinct record for
each operation. The dispatcher advances one chunk per request per pass and releases
the handle lock between passes. Each disk request can have one chunk in
flight on the [native completion port](runtime-design.md#transport).
A single wake can cover several packets. The dispatcher checks all active
tickets before sleeping. It uses a one-millisecond timeout while pipe
requests need service. A pending pipe read can share the worker with a write.
The SDK wakes local waiters after it publishes each completion.

`NtSetInformationFile(FileCompletionInformation)` binds an idle asynchronous
open to one IOCP. Duplicates share the association. Each accepted request
with a completion context reserves one queue slot unless bit zero of the
event handle is set. Completion publishes the status and byte count before
it signals the event or posts the packet. APC completion requires an
unassociated handle. `ReadFileEx` and `WriteFileEx` queue the callback
for the issuing thread. A normal APC runs in `NtTestAlert` or an alertable
wait. The guest allows 256 queued and reserved APCs.

`NtCancelIoFile` selects requests from the calling thread.
`NtCancelIoFileEx` selects all threads and can match one status block.
The final close cancels outstanding requests. If the last chunk completes
before cancellation, the operation keeps its completion result. A canceled
transfer reports the bytes already moved. `NtCancelSynchronousIoFile`
applies only to blocking input and synchronous pipe operations.

Use an SDK with the same address width as the PE image for pending I/O.
The adapters for a different width use temporary status records and reject
asynchronous submission. Direct PE `NtReadFile`, `NtWriteFile`,
`NtDeviceIoControlFile` and `NtFsControlFile` support event and completion
port delivery for pending requests. Use `ReadFileEx` and `WriteFileEx` for
PE completion routines.

## Family ALPC ports

`NtAlpcCreatePort` creates a listener with an absolute, case-sensitive
name. `NtAlpcConnectPort` and `NtConnectPort` wait for a server to receive
the connection message and call `NtAlpcAcceptConnectPort`. Use the accepted
communication handle for subsequent server calls. `NtAlpcDisconnectPort`
disconnects the endpoint. Closing the last handle removes the grant.

`NtAlpcSendWaitReceivePort` supports datagrams, synchronous requests and
replies. Pass `ALPC_MSGFLG_SYNC_REQUEST` with send and receive buffers.
Reply with `ALPC_MSGFLG_REPLY_MESSAGE` and the request ID. A short buffer
returns `STATUS_BUFFER_TOO_SMALL` with the required length and preserves
the queued message. A receive timeout leaves already sent data in transit.

Each endpoint accepts up to 4096 data bytes per message, 32 queued messages
and 32 outstanding reply IDs. Each process family owns its namespace.
The broker supplies the sender process ID and passes the guest thread ID.
The receiving SDK builds a local header. The service excludes security
contexts, message attributes, handle transfer, section views and host
port forwarding. The session `Windows\ApiPort` remains unavailable because
the recorded CSR messages do not establish a valid response protocol.

## Native trace boundaries

The December 17 sample contains nine workloads and seven short baselines.
The following counts use unique names. Each SDK archive includes
`NtCurrentTeb`. The PE column counts direct `ntdll.dll` bindings including
engine-local transfers. Both SDK widths have the same counts.

| Revision | Defined SDK names | PE names | SDK names in 102 workload names | PE names in 102 workload names |
| --- | ---: | ---: | ---: | ---: |
| `e4b192a` | 123 | 112 | 78 | 72 |
| `a7a652d` | 155 | 147 | 99 | 95 |
| `819c546` | 161 | 154 | 99 | 97 |
| `741c1f1` | 162 | 160 | 99 | 102 |
| `0dbb938` | 162 | 160 | 99 | 102 |

The device and memory changes at `0dbb938` extend the supported parameter
modes. All 102 workload names have a PE binding.
The SDK archive defines 99. The PE engine implements the three control
transfers described below. These figures count distinct names. The file,
device and thread tables describe the supported parameter modes.
The `guest_sdk` and `wasm64_guest_sdk` tests compare each generated export
catalog with the [recorded names](../tests/nt-workload-20261217.txt).
Only SDK and engine-local bindings for the selected width count.
For PE32 on the 64-bit SDK, the catalog flags 27 of these names with
`supported32: false`. Check `restriction32` for the affected layouts or
address requirements. Use matching widths for the full set of bindings.

All 24 workload names absent from the original SDK also occur in the matched
baselines. A native entry may come from Windows initialization. Check the PE
imports and guest tests separately before attributing a call to an application.

* The session `Windows\ApiPort` exchanges used 48 bytes of connection data
  and 80-byte or 88-byte messages. The traces do not establish the meaning
  of the output references. `NtConnectPort` returns `STATUS_NOT_SUPPORTED`
  for this endpoint. Unknown absolute names return a name miss.
  `NtAlpcSendWaitReceivePort` rejects handles without a port grant and leaves
  reply storage intact. There is no host port forwarding or CSR dispatcher.
* `NtContinue`, `NtContinueEx` and `NtCallbackReturn` belong to the PE engine.
  The matching Win32Wasmify runtime restores a saved guest context and
  transfers execution. It rejects explicit APC delivery. Callback return
  copies output to the active kernel callback frame and resumes its dispatcher.
  Ordinary callbacks have no such frame and get `STATUS_NO_CALLBACK_ACTIVE`.
  The SDK does not dispatch Windows GUI callbacks.
* Use the PE loader for translated images. `KnownDlls`, `KnownDlls32` and
  the Windows session `SharedSection` have no synthetic system backing.
  Guest data sections use the family namespace described below.

## File and directory APIs

| API | Implemented contract |
| --- | --- |
| `NtCreateFile` | Open a [local device](namespace.md#local-devices) or a mounted file or directory, including output creation, writable opens, truncation, and opens with delete access |
| `NtOpenFile` | Open devices and existing files and directories by guest path or relative to a directory listing handle with the same access and sharing rules |
| `NtReadFile` | Synchronous or overlapped reads on files, NUL and named pipes. Standard input supports synchronous reads |
| `NtWriteFile` | Overlapped writes on files, NUL and named pipes. Synchronous writes at the current position, an explicit offset, or `FILE_WRITE_TO_END_OF_FILE`. Stdout and stderr accept sequential writes |
| `NtDeviceIoControlFile` | Dispatch synchronous or overlapped requests to the [device protocols](#device-protocols) for the handle. Check the control code access bits before dispatch |
| `NtCopyFileChunk` | Synchronous byte-range copy between readable and writable ordinary files at explicit offsets. The destination can also select EOF |
| `NtWaitForSingleObject` | With `SYNCHRONIZE`, wait for an overlapped open to have no pending requests. A synchronous file, device or directory handle is ready immediately. Wait on a guest thread or synchronization object in normal or alertable mode |
| `NtCancelIoFile` | Cancel pending requests from the calling thread for the specified open. Return success even if no request matches |
| `NtCancelIoFileEx` | Cancel pending requests from any thread for the specified open and optional status block. Return `STATUS_NOT_FOUND` if no request matches |
| `NtLockFile` | Try to acquire a shared or exclusive byte-range lock on an ordinary data handle |
| `NtUnlockFile` | Release one exact byte range on the same open object |
| `NtClose` | Release a guest file, directory, standard stream, DOS device, process, thread, section, mutant, or pipe handle |
| `NtDuplicateObject` | Duplicate a file, directory, DOS device, process, thread, section, mutant, or pipe handle within the current guest process. The call can also close the source |
| `NtQueryInformationFile` | Basic, standard, position, access, mode, network-open, attribute tag, file name, normalized file name, internal index, all information, file ID, alignment, compression, default data stream, stat, stat basic, case sensitivity, I/O priority hint, remote device, remote protocol, extended attribute size, and standard link classes |
| `NtSetInformationFile` | Position, EOF, storage allocation, basic attributes, and I/O priority hint, plus deletion and no-replace rename classes on files in writable mounts created with delete access |
| `NtFlushBuffersFile` | Flush a writable ordinary file through the broker |
| `NtFlushBuffersFileEx` | Full, data-only, or data-and-metadata flush on a writable ordinary file, with an empty parameter list |
| `NtFsControlFile` | Query file identity, reparse status, volume presence, compression or allocated ranges. Change sparse allocation or zero data on writable files. Listen, wait, transact and query attributes on named pipes |
| `NtQueryAttributesFile` | Basic metadata for a file or directory by guest path or relative to a directory listing handle |
| `NtQueryFullAttributesFile` | Basic metadata, allocation size, and EOF by guest path or relative to a directory listing handle |
| `NtQueryInformationByName` | `FileStatInformation`, `FileStatBasicInformation`, and `FileCaseSensitiveInformation` by guest path or relative to a directory listing handle |
| `NtQueryDirectoryFile` | Synchronous enumeration with twelve record classes, including records with both 64-bit and 128-bit file IDs |
| `NtQueryDirectoryFileEx` | Synchronous queries with the same twelve record classes and optional restart, single-entry, and no-cursor-update flags |
| `NtQueryVolumeInformationFile` | `FileFsDeviceInformation` for files, pipes, local devices and available standard streams, plus `FileFsVolumeInformation`, `FileFsAttributeInformation`, `FileFsSizeInformation`, both full-size information classes, and `FileFsSectorSizeInformation` for files, directories and volume handles |

Open calls accept case-insensitive guest drive paths and the corresponding NT
aliases derived from the [mount table](namespace.md). Win32 relative paths use
the configured current directory. No drive letters or input/output prefixes
are reserved. Mount selection and access checks happen in the broker.
Ordinary files accept synchronous and asynchronous opens. Directory operations remain synchronous. Reparse traversal is rejected.

The `RootDirectory` field of `OBJECT_ATTRIBUTES` accepts a directory listing
handle with a nonempty relative name. The original mount controls the child's
access and creation rules. The child retains the directory and its ancestors
until the child closes or moves to another directory. A metadata-only directory
handle has no path lookup authority.

For `FILE_OPEN`, an ordinary file handle with an empty object name reopens
the same file with an independent position. The new handle can read an
input file or a file in a writable mount when the supplied handle already has data-read
access. Metadata access is available under a configured mount. Extended attributes,
nonzero initial allocation sizes, and security descriptors are rejected.

Open an existing file under a configured mount with
`FILE_READ_ATTRIBUTES | SYNCHRONIZE` for metadata access. Win32 callers
can open this kind of handle with zero desired access and `OPEN_EXISTING`.
The resulting handle permits metadata queries only.
Ordinary read and metadata opens accept any combination of `FILE_SHARE_READ`,
`FILE_SHARE_WRITE`, and `FILE_SHARE_DELETE`, including zero. The mask applies
to the file handle. Parent directory handles retain their own sharing policy.

An NT open with `SYNCHRONIZE` and optional `FILE_READ_ATTRIBUTES` can open a
directory for metadata under a configured mount. It accepts synchronous directory
or backup-intent mode and any combination of the three share flags. An
empty path relative to the grant opens its root. The handle can query the
directory and its volume. Enumeration requires a separate listing handle.
Backup-intent mode can also open an ordinary file for metadata. A trailing
separator requires a directory.

Use `GENERIC_READ | GENERIC_WRITE` for a file in a writable mount when the same handle
needs both operations. A writable mount supports `FILE_CREATE`, writable
`FILE_OPEN`, `FILE_OPEN_IF`, `FILE_OVERWRITE_IF`, and `FILE_OVERWRITE`.
Output mutation is limited to a writable mount. Writable files in writable mounts accept
any combination of the three NT share flags. The broker preserves these bits
for readers, writers and delete opens. New files support the read-only,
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

Path metadata queries accept both mount roots, ordinary files, and directories.
Set `OBJECT_ATTRIBUTES.RootDirectory` to an open directory listing handle to
query a counted name relative to that directory. An empty relative name
selects the directory itself. A trailing separator requires a directory.
The broker rejects metadata-only handles as lookup roots. It also rejects
parent components, alternate data streams, and reparse points during lookup.
The broker opens and closes a temporary metadata handle within the mount.
The query consumes no session handle.

The stat classes report sizes, timestamps, file IDs, and attributes. The basic
stat class also includes volume identity and the guest disk description.
In `FileStatInformation`, `EffectiveAccess` reports the access of the guest handle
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
Writable opens preserve the requested read, write and delete sharing. For synchronous
file transfers, the guest writes the completion status and byte count before
returning. An accepted overlapped file, device or pipe request returns `STATUS_PENDING`,
completes on a supplied event, and can post one record to an associated I/O
completion port. A supplied I/O APC runs when the initiating thread enters an
alertable wait. The request queue limits each guest to 128 pending operations
and the completion port to 256 queued or reserved records. Keyed I/O remains
unsupported.

`NtCopyFileChunk` requires synchronous opens and explicit source and destination offsets. A destination
offset of `-1` selects EOF. A nonempty copy at or beyond source EOF returns
`STATUS_END_OF_FILE` and sets the source position to the requested offset.
Pass null event and key pointers and set flags to zero.

`NtQueryInformationFile(FileStandardInformation)` also accepts a live disk
inherited stdin handle, unless disabled by `--no-stdin`. It reports the underlying file's EOF,
allocation size, and standard metadata without consuming input.
`FilePositionInformation` queries or sets the position on the same handle.
Disk stdin accepts explicit-offset reads and read-only or copy-on-write
section creation.

The guest treats synchronous file and directory handles as signaled because
their operations complete before control returns to the caller. Overlapped
handles remain unsignaled while a request is pending. Alertable waits dispatch
APCs for the current guest thread and return `STATUS_USER_APC`. For thread
handles, a zero timeout polls, a null timeout waits indefinitely, and a
nonzero timeout specifies an NT interval or deadline. The handle must grant
`SYNCHRONIZE`.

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
host file. `FileIdInformation` returns the selected volume ID and 128-bit file ID
for an already-open file or directory. The [machine identity policy](machine-profile.md#storage-identity)
can preserve backing identity or map it into a shared process-family namespace.
The pair retains the backing filesystem's object lifetime guarantees.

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
directories appear on a fixed local disk with no device characteristic flags.
`FileIsRemoteDeviceInformation` returns false. The guest exposes no extended
attributes, so `FileEaInformation` returns zero and the volume capability
flag is clear. `FileRemoteProtocolInformation` returns
`STATUS_INVALID_PARAMETER` for this local disk.

Directory handles, masks, cursor state, and supported record classes are detailed
in [directory enumeration](directory-enumeration.md). Other information classes
are rejected. Shared writable file mappings require a read-write file
handle and a writable mount. See the [guest registry](registry.md) for key and value operations.
Guest named mutexes and byte and message pipes follow the bounded contracts below.

## Handle attributes

`NtQueryObject` and `NtSetInformationObject` support
`ObjectHandleFlagInformation` for files, filesystem directories, the guest DOS
device directory, and available standard streams. Both flags are local to the
guest handle. Protecting a handle from
close makes `NtClose` return `STATUS_HANDLE_NOT_CLOSABLE` until the flag is
cleared. The current process pseudohandle reports both flags clear and
returns `STATUS_ACCESS_DENIED` on updates. The inherit flag is available
for inspection and copying. Child creation supports inheritance of selected files, directories, streams,
events, semaphores, mutants, local devices and pipes. See [child processes](broker-processes.md).

Each process argument to `NtDuplicateObject` can be the current process
pseudohandle or an open handle with `PROCESS_DUP_HANDLE`. With
`DUPLICATE_CLOSE_SOURCE`, the call closes the source after it validates the
source process and handle, even if target authorization or allocation fails.
A source protected from close stays open. Use a null target process with
`DUPLICATE_CLOSE_SOURCE` to close the source without creating a duplicate.
A file duplicate needs a free handle slot before the source is closed.
Thread and section duplicates share one object and can retain or reduce
the source handle's access rights. The last close releases the PAL handle.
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

`NtOpenDirectoryObject` opens `\DosDevices` or `\??` with query access.
`NtQueryDirectoryObject` lists configured drive aliases and supports single-entry,
batched, continuation and restart queries. `NtOpenSymbolicLinkObject` and
`NtQuerySymbolicLinkObject` expose each drive's volume GUID alias. Numbered
`\Device\HarddiskVolumeN` roots exist only through explicit mounts.
These are guest names. File opens and metadata queries resolve the aliases
through the same mount namespace and access policy. Alias handles support
close, same-access duplication and handle flags.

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
the configured mount namespace. The current process pseudohandle and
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

`NtCreateUserProcess` loads a Wasm, PE32, or PE32+ image from the guest mount
namespace and starts an independent sandbox worker. PE images require the
configured translator, model and code cache. The broker sends counted image
bytes to the compiler, which uses its matching embedded SDK. Process parameters supply UTF-16 image,
command line, environment and current directory. Normalized and relative
process parameter strings are accepted. The client-ID attribute returns the
child identities. The initial thread can start suspended, and `NtResumeThread`
releases it before the first guest instruction. Process and initial-thread
handles support basic queries and completion waits.
`NtTerminateProcess` also accepts a child handle with termination access.
Completion is separate from exit code 259.

The broker's [process manager](broker-processes.md) reserves memory, handles
and worker slots from one family budget. Multiple siblings and nested processes
can run concurrently. Successful creation transfers half of the calling Store's
remaining fuel within its monotonic descendant allowance. Write partitions
return unused capacity after verified cleanup. Failed creation rolls back its
reservation. Guest process IDs are assigned by the broker; initial thread ID
is one, independently of native Windows worker IDs.
Child sessions inherit the parent's explicit mounts and standard-stream permissions.
`PROCESS_CREATE_FLAGS_INHERIT_HANDLES` copies inheritable file, directory,
stream, mutant, event, semaphore, device and pipe handles. `PS_ATTRIBUTE_HANDLE_LIST` restricts the selected set. The child
retains handle values, access, close protection and shared open-file identity.
Shared positions, locks and directory cursors remain broker-owned. Standard
bindings use `STARTF_USESTDHANDLES`. Parent closure before child resume leaves
the child grants valid. Section and debug objects still require shared broker
object support before they can be inherited.
The default family limit is 16 live workers and can be set with `--workers`.
Closing the last guest handle releases its control grant. Execution and cleanup
can continue after that closure. Parent shutdown cancels and joins its subtree;
siblings remain runnable. Compiler operations share bounded admission and
receive the same cancellation token as the process being prepared. Additional process
attributes require further implementation.

`DbgUiConnectToDbg` creates a guest debug object and stores it in the current
TEB. `DbgUiGetThreadDebugObject` retrieves that handle. Debugger threads can
attach to the current guest, wait for `DebugBreak` and `RaiseException`, and
continue or reject the exception. Event client IDs select the issuing thread.
Closing the debug object wakes waits and pending exceptions; kill-on-close
ends an attached guest. Cross-session attachment and machine-fault recovery
require additional debugger integration.

Activation contexts use Wine's manifest parser with guest file reads and PE
resource lookup. Each guest thread owns its activation stack. External and
resource manifests support reference ownership, active-context lookup, keyed
section lookup, and detailed information queries. Translated image loaders
register mapped module ranges and guest paths for resource and assembly lookup.

## Guest threads

Guest mutexes support creation and open by name, recursive ownership, release,
timed and indefinite single-object waits, and abandoned ownership after thread
return, ExitThread, process return or process termination. The broker shares
names and objects within one process family. Independent root sessions have
separate namespaces. A wait keeps its grant live independently of handle
closure. Mutants retain ownership until release or abandonment. Inherited
anonymous mutants preserve parent ownership and remain valid after parent
handle closure.

`NtCreateEvent`, `NtOpenEvent`, `NtQueryEvent`, `NtSetEvent`, `NtResetEvent`
and `NtClearEvent` use family-owned manual-reset and auto-reset events.
Signals survive duplicated or inherited handles. `NtWaitForMultipleObjects`
supports WaitAny and atomic WaitAll for events, semaphores, timers and mutants, with polling,
finite deadlines and indefinite waits. A failed WaitAll consumes no signals.
Mixed waits also accept threads, child processes and file handles. An alertable wait can dispatch guest APCs.

Guest named pipes support synchronous and overlapped byte-stream and message connections with independent
inbound and outbound buffers, each at most 65,536 bytes. Their names use the
guest `\\.\pipe\` namespace and do not resolve to host pipe names. Clients open
through CreateFile; servers use NtCreateNamedPipeFile or CreateNamedPipe.
Listen, disconnect, peek, pipe information, read, write, and duplicate/close are
supported. Message reads stop at a message boundary; a short read returns
`STATUS_BUFFER_OVERFLOW` with the transferred byte count and retains the rest.
Byte reads on message pipes can consume multiple messages. Concurrent writers
retain their message boundaries, including messages larger than the buffer.
Peek reports the first message length and the queued message count.
Pending transfers retain their connection generation. Disconnect cancels old
operations before a later connection can use their buffered state.
Overlapped pipe reads, writes, listens and transactions use the shared
asynchronous I/O subsystem. A transaction uses both queues of the endpoint
until the reply arrives. Its byte count covers the reply. Cancellation
cannot recall a message that the peer has already received. Connections can cross workers within one process family.
Pipe buffers reside in the broker.
Blocking writes complete the requested byte count as readers free buffer space.
Nonblocking buffered writes complete the request when it fits and report zero
when buffer space is insufficient. Direct handoff from a nonblocking writer to
a pending reader is outside this profile. Empty nonblocking reads return
`STATUS_PIPE_EMPTY`. Final endpoint
closure wakes a pending operation before releasing its last object reference.

`NtCreateThreadEx` starts a routine with the Win32 thread entry signature
`DWORD WINAPI routine(void*)` in the current guest through `thread_spawn`.
Pass the process pseudohandle or an open guest process handle with
`PROCESS_CREATE_THREAD`. Use `THREAD_ALL_ACCESS`, zero or
`THREAD_CREATE_FLAGS_CREATE_SUSPENDED` creation flags, zero
`ZeroBits`, and zero commit and reserve sizes to select the default stack.
Pass null or empty object attributes. An optional `PS_ATTRIBUTE_CLIENT_ID`
output returns the guest process and thread IDs. The returned handle supports
waits, exit-code queries, and close. `NtResumeThread` accepts a handle with
THREAD_SUSPEND_RESUME and returns the previous count. Custom access masks,
arbitrary running-thread suspension, and other creation attributes are outside
this contract. A suspended thread left at guest shutdown exits without running
its entry.

PE callers need a registered executor for the image width. The new thread
starts through the executor with the PE entry address and the original
argument. For a PE32 image on a 64-bit SDK, pass null for the object
attributes and the thread attribute list.

`NtYieldExecution` asks the host scheduler to yield the calling thread's
remaining time slice. It returns `STATUS_SUCCESS` or
`STATUS_NO_YIELD_PERFORMED` according to the scheduler's result.

`NtQueryInformationThread` accepts the current-thread pseudohandle or a thread
handle that is still open. `ThreadBasicInformation` returns the guest IDs, exit
status, affinity, and priority. A running thread reports `STATUS_PENDING`.
The TEB address is available for the calling thread. A query for another
thread returns a null TEB address. The current priority follows the guest
process priority class plus its relative native thread priority.
`ThreadGroupInformation` returns mask 1 in group 0.
`ThreadIdealProcessorEx` reports processor 0 in that group. Each class
requires its exact record size and reports the number of bytes on success.

`NtSetInformationThread(ThreadBasePriority)` accepts relative priorities from
-2 through 2 and sets the worker thread's native scheduling priority.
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
linear offsets and supports automatic read-write allocation, release
for reuse, query and checked copies. Fixed placement can reuse a released
tracked range. Separate commitment, private page protection, decommit, reset
and locking require wasm64. Read-only, copy-on-write and shared writable
section views occupy linear memory. Unmapping restores accessible private
storage. A direct write to a read-only view reports a guest protection trap.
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
| `NtQueryVirtualMemory` | `MemoryBasicInformation` returns a run of pages with the same allocation and state. `MemoryRegionInformation` returns the entire live allocation and the sum of its committed pages, even when the queried page is reserved. See the additional query classes below. |
| `NtSetInformationVirtualMemory` | `VmPrefetchInformation` validates a nonempty array of ranges and accepts flags 0 or 1. Prefetch is advisory. |
| `NtReadVirtualMemory`, `NtWriteVirtualMemory` | Copy between guest ranges with `PROCESS_VM_READ` or `PROCESS_VM_WRITE`, respectively. An inaccessible source reports zero bytes. A partially writable destination receives the writable prefix. Both failures return `STATUS_PARTIAL_COPY` and report the bytes copied. |
| `NtFlushInstructionCache` | Accept a current guest process handle and succeed without a host cache operation. Guest mappings hold data, and the AOT image is separate. |

`NtAllocateVirtualMemory` also accepts `MEM_RESET` with `PAGE_READWRITE` or
`PAGE_NOACCESS` for a nonempty, page-aligned subrange of a live allocation.
The kernel can discard the contents and preserves reservation and commit state.
The Win32 `DiscardVirtualMemory` contract additionally requires all pages in
the range to be committed.

The memory query adapter uses the caller's pointer width for these records.

- `MemoryMappedFilenameInformation` copies a registered image path or the
  guest NT filename saved when the file section was created. A view keeps
  its name after the section closes. Renames do not change this snapshot.
- `MemoryWorkingSetExInformation` reports accessible committed guest pages
  as valid. Protection and shared mapping bits describe guest memory.
  Physical residency and NUMA placement are outside this model.
- `MemoryImageInformation` returns the registered image base and size. A live
  ordinary allocation returns a zero record. A free address fails.
- `MemoryImageExtensionInformation` accepts selector zero and flags zero.
  Translated images have no native image extension. The result is empty.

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
| `NtCreateSection`, `NtCreateSectionEx` | Create a page-backed `SEC_COMMIT` section with an optional family name, or an unnamed file-backed section. File-backed sections accept `PAGE_READONLY` or `PAGE_WRITECOPY` with read access, or `PAGE_READWRITE` with read-write access in a writable mount. The `Ex` form takes a null extended-parameter array and zero count. |
| `NtOpenSection` | Open a guest page-backed section by name. The guest supports read-only and shared writable mappings. The name expires at the last handle close. Views retain the backing pages. Named file sections and directory handles are unavailable. |
| `NtQuerySection` | `SectionBasicInformation` reports a null base, `SEC_COMMIT` and a page-rounded size for anonymous sections, or `SEC_FILE` and the exact size for file-backed sections. Requires `SECTION_QUERY`. `SectionImageInformation` reports `STATUS_SECTION_NOT_IMAGE` after checking the buffer size and handle rights. |
| `NtMapViewOfSection`, `NtMapViewOfSectionEx` | Map a view in the current guest. Offsets use 64 KiB alignment. A zero view size maps through the end of the section. The `Ex` form takes zero flags, a null extended-parameter array, and zero count. |
| `NtFlushVirtualMemory` | Flush a range in a live file view of the current guest. A zero size selects the remainder of the view. Anonymous views return `STATUS_NOT_MAPPED_DATA`. |
| `NtUnmapViewOfSection`, `NtUnmapViewOfSectionEx` | Release a guest view. The `Ex` form takes zero flags. |

Multiple views share backing pages until a write makes a private copy of a
page in a `PAGE_WRITECOPY` view. A view stays valid after `NtClose` releases
its section handle. The broker grants file-backed sections to the worker with
map-read access and, for a shared writable section, map-write access. See [shared mappings](win32-sdk.md#shared-mappings) for view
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
A null interval waits until the session deadline. An APC interrupts the host delay and the guest drains the queue on the waiting thread.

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
namespace, VM manager, or directory mounts. Wine still supplies the narrow
wrappers for compressed file size, drive type, and final path queries, and
the wrappers for the temporary path APIs.

The file and environment patches retain fixes to Wine's algorithms and NT
class dispatch. File changes cover search cleanup without SEH, counted
rename validation, and file information classes. Environment changes cover
buffer lengths, allocation errors, and the OEM code page for environment
snapshots. The metadata patch keeps the single broker request for a file
summary or a paired volume query.

WIDL generates COM headers from the pinned Wine IDL files. The
`guest/wine-platform.h` includes the Wine UTF-16 CRT headers and selects Windows
NT version semantics. The [C runtime](c-runtime.md) supplies the implementations.
Wine debug messages are disabled in the Wasm build.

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
| Read or update the process environment | Wide and ANSI variable get, set, expansion, snapshot and free, plus wide block replacement | Guest RTL environment routines and guest process parameters | `startup_read` with the environment selector for launch grants, guest linear memory, `text_compare` for names, and `text_convert` for encoding |
| Read the original command line | `GetCommandLineW` and `GetCommandLineA` | The wide command line is available through `NtQueryInformationProcess(ProcessCommandLineInformation)` | `startup_read` with the argument selector and `text_convert` for the ANSI copy |
| Read or replace the standard-handle bindings | `GetStdHandle`, `SetStdHandle`, `SetStdHandleEx`, `GetStartupInfoW`, and `GetStartupInfoA` | Guest process parameters hold the slots. The open handles keep their own rights and lifetimes | `io_query` with the object-kind selector checks inherited stream availability |
| Read or set process error mode | `GetErrorMode` and `SetErrorMode` | `NtQueryInformationProcess` and `NtSetInformationProcess` with `ProcessDefaultHardErrorMode` | Guest process state |
| Query an object's identity | `GetFileInformationByHandleEx` with `FileIdInfo` | `NtQueryInformationFile` with `FileIdInformation` | `io_query` with the file domain with the identity selector |
| Query combined handle metadata | `GetFileInformationByHandle` and `GetFileInformationByHandleEx(FileNameInfo)` | Batched guest file and volume summary, or guest-local `FileNameInformation` | `io_query` with the file domain with the summary and volume serial |
| Query volume and filesystem attributes | `GetVolumeInformationByHandleW` | Guest volume and filesystem queries, batched when both outputs are requested | `io_query` with the volume domain with volume, filesystem, or combined attributes |
| Query volume attributes by root path | `GetVolumeInformationW` and `GetVolumeInformationA` | Open the volume with `NtOpenFile`, then query its volume and filesystem attributes | `open` for root metadata and `io_query` for the selected mount |
| Query volume capacity | `GetDiskFreeSpaceW/A` and `GetDiskFreeSpaceExW/A` | Metadata-only `NtOpenFile`, then `NtQueryVolumeInformationFile` with `FileFsSizeInformation` or `FileFsFullSizeInformation`, respectively | `open` in directory metadata mode and `io_query` with the volume domain with the shared capacity selector |
| Query detailed volume usage | `GetDiskSpaceInformationW/A` | Metadata-only `NtOpenFile`, then `NtQueryVolumeInformationFile(FileFsFullSizeInformationEx)` | `open` in directory metadata mode and `io_query` with the volume domain with the capacity selector |
| Discover granted drives | `GetLogicalDrives` and `GetLogicalDriveStringsW/A` | `NtOpenDirectoryObject` and `NtQueryDirectoryObject` | Guest drive aliases |
| Query a granted DOS device | `QueryDosDeviceW` with a drive alias or null for the list | `NtOpenSymbolicLinkObject` and `NtQuerySymbolicLinkObject`, or the DOS directory query | Guest drive aliases |
| Classify a granted drive | `GetDriveTypeW/A` | Open the guest directory and return `DRIVE_FIXED` on success | `open` and `close` |
| Find the guest drive for a path | `GetVolumePathNameW/A` | Resolve the DOS path and select its guest drive | Guest drive aliases |
| Query a handle's path | `GetFinalPathNameByHandleW/A` with `VOLUME_NAME_DOS`, `VOLUME_NAME_NT`, `VOLUME_NAME_GUID` or `VOLUME_NAME_NONE`, and `GetFileInformationByHandleEx(FileNormalizedNameInfo)` | `ObjectNameInformation` for the opened spelling, the normalized name query for filesystem spelling, and DOS device links for the NT prefix | Guest handle state and `file_name` |
| Open a file for metadata under a configured mount | `CreateFileW` with zero access and `OPEN_EXISTING` | `NtCreateFile` with synchronous attribute-read access | `open` in metadata mode |
| Read and write a new output file | `CreateFileW` or `CreateFile2` with both generic access bits and `CREATE_NEW` | `NtCreateFile` with `FILE_CREATE`, then synchronous read and write | `open` in read-write creation mode, `read`, and `write` |
| Transfer data at an explicit offset on a synchronous file | `ReadFile` and `WriteFile` with `OVERLAPPED` and a null event, `GetOverlappedResult`, and `GetOverlappedResultEx` | `NtReadFile` and `NtWriteFile` complete the status block inline. `NtWaitForSingleObject` reports the idle handle as signaled | `read` and `write` for data and guest handle state for the wait |
| Append to a newly created output | `CreateFileW/A` or `CreateFile2` with `FILE_APPEND_DATA` and optional `GENERIC_READ` | `NtCreateFile` with append-only access, then `NtWriteFile` at EOF | `open` with append access and the existing `write` |
| Open, create, or truncate a file in a writable mount | `CreateFileW/A` or `CreateFile2` with the selected disposition | `NtCreateFile` under a writable mount | `open` in the corresponding output mode |
| Copy an ordinary file to a writable mount | `CopyFileW/A`, `CopyFileExW/A`, or `CopyFile2`, with progress and cancellation on the extended calls | `NtCopyFileChunk` for copies without progress or cancellation. Calls with either use synchronous reads and writes and can set file disposition | `file_copy_range` or `read` and `write`, plus metadata services |
| Duplicate or move a file or directory handle | `DuplicateHandle` with `DUPLICATE_SAME_ACCESS` and optional `DUPLICATE_CLOSE_SOURCE` | `NtDuplicateObject` validates process rights and shares the open file state | `io_duplicate` and `close` |
| Convert the current process pseudohandle to a regular handle | `DuplicateHandle` with `GetCurrentProcess()` as the source handle | `NtDuplicateObject` creates a guest process handle with the selected access | Guest handle state |
| Compare two handles | `CompareObjectHandles` | `NtCompareObjects` compares the identity of the objects referenced by the handles | Guest handle state |
| Reopen the same ordinary file | `ReOpenFile` for data-read or metadata access | `NtCreateFile` with an empty name relative to a file handle | `file_reopen` with the original handle as read authority |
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
| Copy current-process memory | `ReadProcessMemory` and `WriteProcessMemory` | `NtReadVirtualMemory` and `NtWriteVirtualMemory` with guest process rights | `vm_transfer` |
| Request instruction-cache synchronization | `FlushInstructionCache` | `NtFlushInstructionCache` validates the guest process handle | Guest-local success for the AOT runtime |
| Flush a mapped view | `FlushViewOfFile` | `NtFlushVirtualMemory` checks the view range and reports anonymous views to Wine as `STATUS_NOT_MAPPED_DATA` | `view_flush` |
| Prefetch guest memory or discard committed contents | `PrefetchVirtualMemory` and `DiscardVirtualMemory` | `NtSetInformationVirtualMemory(VmPrefetchInformation)` and the guest reset operation | Guest linear memory |
| Query guest processor topology | `GetLogicalProcessorInformation`, `GetLogicalProcessorInformationEx`, `GetNumaHighestNodeNumber`, `GetNumaNodeProcessorMaskEx`, and `GetSystemCpuSetInformation` | `NtQuerySystemInformation` and `NtQuerySystemInformationEx` with topology and CPU set classes | Guest-local topology |
| Read the current guest processor number | `GetCurrentProcessorNumber` and `GetCurrentProcessorNumberEx` | `NtGetCurrentProcessorNumber` and `NtGetCurrentProcessorNumberEx` report processor 0 in group 0 | Guest-local topology |
| Read CPU accounting for the guest topology | `GetSystemTimes`, `QueryIdleProcessorCycleTime`, and `QueryIdleProcessorCycleTimeEx` | Processor performance and idle cycle classes of `NtQuerySystemInformation` and `NtQuerySystemInformationEx` | `process_times` and guest-local idle counters |
| Exit the current process | `ExitProcess` and `TerminateProcess` on the current process | `RtlExitUserProcess` and `NtTerminateProcess` | `process_exit` |
| Create a disposable output file | `CreateFileW` or `CreateFile2` with `CREATE_NEW` and `FILE_FLAG_DELETE_ON_CLOSE` | `NtCreateFile` with `FILE_CREATE` and `FILE_DELETE_ON_CLOSE` | `open` with the delete-on-close option |
| Mark or unmark a new output for deletion | `SetFileInformationByHandle` with `FileDispositionInfo` or `FileDispositionInfoEx` | `NtSetInformationFile` with either disposition class. The extended class also accepts delete with POSIX semantics | `open` with delete access and `file_delete_pending` |
| Rename or remove an object in a writable mount | `MoveFileW/A`, `MoveFileExW/A` with optional replacement, `DeleteFileW/A`, and `RemoveDirectoryW/A` | `NtOpenFile` or `NtCreateFile` with delete access, followed by rename, disposition, or close | `open`, `file_rename`, and `file_delete_pending` |
| Locate temporary output or reserve a filename | `GetTempPathW/A`, `GetTempPath2W/A`, and `GetTempFileNameW/A` | Guest environment and path resolution, `NtQueryAttributesFile`, `NtGetTickCount` and `NtCreateFile` for automatic names | Existing clock, text, and file services |
| Query attributes by path | `GetFileAttributesW` and `GetFileAttributesExW` | `NtQueryAttributesFile` and `NtQueryFullAttributesFile` | `path_info` |
| Query stat or case sensitivity by path | `GetFileInformationByName` with `FileStatByNameInfo`, `FileStatBasicByNameInfo`, or `FileCaseSensitiveByNameInfo` | `NtQueryInformationByName` | `path_info` with the stat or case sensitivity selector |
| Query case sensitivity by handle | `GetFileInformationByHandleEx(FileCaseSensitiveInfo)` | `NtQueryInformationFile(FileCaseSensitiveInformation)` | `io_query` with the file domain with the case sensitivity selector |
| Query storage attributes | `GetFileInformationByHandleEx` with `FileAlignmentInfo` or `FileCompressionInfo` | `NtQueryInformationFile` with the corresponding file information class | `io_query` with the file domain with the alignment or compression selector |
| Query stored size by path | `GetCompressedFileSizeW/A` | Grant-relative path lookup with host `FileCompressionInformation` | `path_info` with the compression selector |
| Query sector sizes and alignment | `GetFileInformationByHandleEx(FileStorageInfo)` | `NtQueryVolumeInformationFile(FileFsSectorSizeInformation)` | `io_query` with the volume domain with the sectors selector |
| Query the default data stream | `GetFileInformationByHandleEx(FileStreamInfo)` | `NtQueryInformationFile(FileStreamInformation)` | `io_query` with the file domain with the basic selector |
| Query the remote protocol | `GetFileInformationByHandleEx(FileRemoteProtocolInfo)` | `NtQueryInformationFile(FileRemoteProtocolInformation)` reports the local disk result | Guest device description |
| Set output-file timestamps or suppress automatic updates | `SetFileTime` | `NtSetInformationFile` with the timestamp subset of `FileBasicInformation` | `file_set_basic` |
| Set metadata by handle | `SetFileInformationByHandle` with `FileEndOfFileInfo` or `FileBasicInfo` | `NtSetInformationFile` with `FileEndOfFileInformation` or `FileBasicInformation` | `resize` and `file_set_basic` |
| Set an I/O priority hint | `SetFileInformationByHandle(FileIoPriorityHintInfo)` | `NtSetInformationFile(FileIoPriorityHintInformation)` | Guest open state |
| Reserve or release file allocation | `SetFileInformationByHandle(FileAllocationInfo)` | `NtSetInformationFile(FileAllocationInformation)` | `file_allocate` |
| Query a virtual disk or mount | `DeviceIoControl`, `FindFirstVolumeW` and volume path lookups | `NtDeviceIoControlFile` selects the device handler | Guest drive table and `io_query` volume facts |
| Compare guest file identities | `DeviceIoControl(FSCTL_GET_OBJECT_ID)` | `NtFsControlFile` | `io_query` with the file identity selector |
| Change sparse allocation or zero a byte range | `DeviceIoControl(FSCTL_SET_SPARSE)` and `DeviceIoControl(FSCTL_SET_ZERO_DATA)` | Synchronous `NtFsControlFile` on a writable output handle | `file_set_sparse` and `file_zero_range` |
| Query compression format | `DeviceIoControl(FSCTL_GET_COMPRESSION)` with a two-byte result buffer | Synchronous `NtFsControlFile` on a granted handle | Existing `io_query` with the file domain with the compression selector |
| Query allocated byte ranges | `DeviceIoControl(FSCTL_QUERY_ALLOCATED_RANGES)` with an offset and length | Synchronous `NtFsControlFile` on an ordinary file with data read access | `file_allocated_ranges` |
| Read redirected standard input | `GetStdHandle` and `ReadFile` | Sequential `NtReadFile` on the guest standard input handle | `io_read` |
| Query the size of redirected disk input | `GetFileSize`, `GetFileSizeEx`, and `GetFileInformationByHandleEx(FileStandardInfo)` | `NtQueryInformationFile(FileStandardInformation)` on the live standard input handle | `io_query` with the file domain with the disk stdin selector |
| Identify a standard stream | `GetFileType` | `NtQueryVolumeInformationFile(FileFsDeviceInformation)` | `io_query` with the object-kind selector |
| Query and write to a console output stream | `GetConsoleMode`, `GetConsoleOutputCP`, and `WriteConsoleW/A` | Guest standard stream handles | `terminal_query` and encoded `io_write` |
| Query console screen state | `GetConsoleScreenBufferInfo` | Inherited console output handles | A fixed screen record through `terminal_query` |
| Read from a console input stream | `GetConsoleMode`, `GetConsoleCP`, `ReadConsoleW/A`, and `ReadFile` | Inherited guest standard input handle, unless disabled by `--no-stdin` | `terminal_query` and `io_read` with the selected encoding |
| Read console input events | `ReadConsoleInputA/W` | Guest console input handle | ANSI or UTF-16 20-byte event records through the cancellable `terminal_read` path |
| Change console modes | `SetConsoleMode` | Inherited console input or output handles | `terminal_set_mode` with native mode validation |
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

`tests/nt-compat.c` checks mixed waits, condition variables, timers,
thread pool callbacks and ALPC request and reply messages. It also calls
the PE adapters with a pending pipe read and write. The test checks the
event, the original status block address in the IOCP packet and the
arguments of the APC on the waiting thread. A test executor runs a
suspended PE thread after resume and verifies its exit code.
`tests/sdk-devices.c` checks local device handles, mount queries, file
identity, mapped view names, pipe transactions and device completions.
`tests/pe-messages.c` checks memory query records at both PE widths before
and after image removal. See the [device and image checks](verification.md#device-controls-image-queries-and-nt-bindings).

`tests/nt-files.c` calls both directory queries, the relative stat
query and the storage alignment query through the PE adapters.
`tests/file-operations.c` checks that 16 simultaneous read requests each
produce one IOCP record. `tests/sdk-async.c` checks a transfer across two
64 KiB chunks, EOF, duplicate handles, cancellation and final close. Each
request must produce exactly one packet with the final byte count.

`tests/files.cpp` collects disk writes in reverse order. It checks write
budget reservations, output buffer retries, close during a pending read,
cancellation, ticket reuse, queue limits and independent notifications for
an inherited open.

`tests/process-create.c` connects a child to its parent's ALPC listener.
It checks the sender process ID, connection data, a datagram and a combined
wait on an event and the child process. The test runs with all four
combinations of 32-bit and 64-bit guests. `tests/objects.cpp` checks port
isolation between families, connection refusal, reply IDs, queue limits
and separate queue reservations for I/O and wait packets.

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
It checks the guest volume label, filesystem name, feature flags, and maximum
component length on open file and directory handles. It also compares file
IDs, directory case flags, and short-buffer results for the stat and case sensitivity queries. A
guest policy test checks that by-name lookup rejects a junction to a location
outside the grant and preserves the output buffer.
The direct NT directory test runs on native Windows, wasm32, and wasm64. It
compares names from a 1,000-entry search across PAL batches, including
buffers one byte short of an exact fit. It checks that queries with
`SL_NO_CURSOR_UPDATE` preserve the ordinary cursor shared by duplicate handles.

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
The [`wani_v6` contract](runtime-design.md#internal-guest-abi) lists 89
function imports. One PAL operation can serve several NT entry points or
parameter modes, so the remaining NT export count gives no estimate of the
number of PAL operations needed.

| Family | Current evidence | Gaps to check |
| --- | --- | --- |
| File and directory access | Native and WASM tests cover synchronous I/O, output creation and truncation, rename with optional replacement, deletion of files and empty directories by path, and synchronous copy with progress and cancellation. Guest tests cover overlapped file transfers, cancellation, I/O APCs and automatic IOCP posts. The broker suite also checks grant boundaries and rejects writable opens of existing hard-linked files | Directory change notification, `ReplaceFile` backup and metadata merge semantics |
| File and volume metadata | Native and WASM tests cover sizes, file identity, combined handle information, stat and case sensitivity by handle and path, guest-visible names, alignment, compression details and stored size by path, filesystem attributes by handle and volume root, volume device information, drive type, volume capacity, and output attribute and timestamp updates. The directory suite checks DOS device queries and reopening a file by its NT path. SDK tests reopen a file by its volume GUID path | Other metadata updates |
| Startup and streams | Native and WASM tests cover wide, ANSI, and NT command-line queries, changing standard-handle bindings and redirecting through an ordinary file, explicit startup environment values, wide and ANSI environment variables, snapshots, expansion, exit status, and file access relative to the current directory. The WASM stream suite checks console modes, text I/O, disabled input, event queue behavior, deadlines for blocked reads, and screen state queries through ConPTY | Console mode changes and screen-buffer updates |
| Clocks | Native and WASM tests cover UTC reads, Gregorian calendar conversion, date conversion across a daylight transition and a historical rule change, monotonic counters, millisecond ticks, interrupt time, standard and precise active uptime, clock adjustments, time zone enumeration, annual rules, and relative and absolute delays | Precise active uptime across system suspend and resume |
| Entropy | Native and WASM tests cover the system RNG wrappers, requests that span multiple PAL transfers, and argument errors. Direct PAL tests check the end of guest memory | Named or custom cryptographic providers |
| Memory and runtime support | Native and WASM tests cover process and private heaps, page reservation, commit, decommit, memory queries, release, and current-process memory transfers. WASM tests cover inaccessible ranges, protection, the session quota, reuse of released pages, anonymous section views, and read-only and copy-on-write file views. Cross-process tests cover shared writable file views, range locks and cleanup after process termination | Cross-process memory transfers, broader executable-section modes, C++ unwinding and general DLL unload behavior. See the [CRT](c-runtime.md) and [native PE](native-pe.md) guides for supported execution paths |
| Thread and synchronization | Native, wasm32, and wasm64 tests cover suspended starts and resume, native relative priorities, guest named mutex recursion and abandonment, events, atomic waits on events, mutants and semaphores, cross-worker byte and message pipes, recursive heap locks, and control handlers during computation and blocked input. SDK tests also cover thread IDs, access checks, exit status, affinity, TEB/TLS isolation, concurrent allocation, shared locks, condition variables, mixed waits, APCs, thread pool callbacks and ALPC request and reply messages | Running-thread suspension, thread times and descriptions |
| Other host objects | Native and WASM tests cover guest handle attributes and identity, same-process handle moves, current process identity and pseudohandle duplication, exit status, CPU time and cycles, process error modes, guest priority settings, job queries, and changes to the process handle count. WASM tests check the current guest CPU number against the reported topology | Registry APCs, access to other processes, networking, and GUI require review of their resource and authority models |

## Device protocols

The SDK selects a handler from the open [device](namespace.md#local-devices).
Unknown control codes return `STATUS_INVALID_DEVICE_REQUEST`. The broker
receives bounded file and volume queries. The SDK keeps raw control codes
and guest pointers local.

| Target | Supported requests |
| --- | --- |
| Mounted file, directory or volume | `IOCTL_STORAGE_QUERY_PROPERTY` for device, adapter and access alignment (0, 1, 6). Use the standard or existence query. An eight-byte header gives the full descriptor size. |
| Mounted file, directory or volume | `IOCTL_STORAGE_GET_DEVICE_NUMBER`, disk geometry and extended geometry, length and write policy. The device number starts at zero for A. |
| Mount manager | `IOCTL_MOUNTMGR_QUERY_POINTS` and the single and multiple DOS volume path queries. The filter can specify a symbolic link, a unique ID or an NT device name. |
| Mount device | Name and unique ID queries return the guest NT device name. |
| Volume | `FSCTL_IS_VOLUME_MOUNTED` checks the guest drive. A directory open on the NT volume name selects the root directory. |
| Mounted file or directory | `FSCTL_GET_OBJECT_ID` returns a 64-byte record for Wine identity comparisons. The SDK combines the volume and file identities in the first 16 bytes and clears the extended fields. It does not create an NTFS object ID. |
| Mounted file or directory | `FSCTL_GET_REPARSE_POINT` with a nonempty output buffer returns `STATUS_NOT_A_REPARSE_POINT`. The broker rejects reparse traversal. |

The console device accepts a server ID query and bounded user messages
for the console code page, language, mode, screen information and title.
The virtual console uses ID 4 and the application path as its initial title.
A redirected stream has no console mode. A KsecDD handle accepts RNG and
no-input RNG_REKEY requests up to 64 KiB. Both draw fresh system random
bytes. The guest has no private key state to reset.

ConDrv messages use the SDK pointer width. The adapter accepts one input
buffer and up to two output buffers. Use a live console handle for mode
and screen information. Network devices, serial ports and arbitrary host
driver requests are outside this profile.

The pipe namespace supports `WaitNamedPipe` with a server default or an
explicit timeout. Waiting does not claim an instance. A transaction requires
a duplex message endpoint in blocking message-read mode. Use
`TransactNamedPipe` with nonempty input and output buffers. The broker records
the original client and server process IDs. Process and session attribute
queries use guest IDs. Custom pipe attributes have no backing store.
