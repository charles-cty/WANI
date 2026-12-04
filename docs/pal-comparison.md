# WANI and Drawbridge PAL interfaces

WANI's `wani_v1` at `59e74ba` had 40 imports. The ABI grew from 11 imports at
`4683435` to 25 at `5c4684b` as the SDK added Win32 coverage. At `59e74ba`, 25
imports served files, directories, and volumes. Twelve of those were read-only
metadata imports. Three more imports served standard streams. The worker
handled the other 12 imports locally. The broker protocol had 28 guest-requested
operations plus an internal session completion operation.

The 29 additions included 11 read-only metadata imports and two metadata update
imports. The two updates used the same host operation. `wani_v2` consolidates
those updates and the fixed-size queries. The consolidation reduced the count
to 31 at `c17e0b0`.

The current `wani_v3` ABI has **73 function imports** and one optional shared
memory import. The C++ worker binds 65 functions, including eight for virtual
memory, six for sections and views, and two for address-based waits and wakes. The
Rust thread module binds eight functions. The WANI broker protocol has 31
operations plus session completion. The 2011 Drawbridge ABI had 36 calls.
Its 12 stream calls cover files, networking, and mappings.
[Current ABI](runtime-design.md#internal-guest-abi) ·
[Current broker protocol](../src/common/protocol.hpp#L12)

## Drawbridge interface list

Section 4 of the 2011 Drawbridge paper publishes 36 calls. Each row gives the
published signatures, including return types where the paper supplies them.
Drawbridge's `dkpal` library presents the ABI, and `dkmon` is the security
monitor. WANI's versioned import module is the guest-to-worker ABI. The worker
and broker also use a C++ contract to call the host backend.
[Drawbridge §4, pp. 294–295](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI host boundary](host-boundary.md#responsibilities)

| Family | Count | Published calls |
| --- | ---: | --- |
| Virtual memory | 3 | `VOID *DkVirtualMemoryAlloc(Addr, Size, AllocType, Prot)`<br>`DkVirtualMemoryFree(Addr, Size, FreeType)`<br>`DkVirtualMemoryProtect(Addr, Size, Prot)` |
| Threads | 5 | `DKHANDLE DkThreadCreate(Addr, Param, Flags)`<br>`DkThreadDelayExecution(Duration)`<br>`DkThreadYieldExecution()`<br>`DkThreadResume(ThreadHandle)`<br>`DkThreadExit()` |
| Synchronization | 7 | `DKHANDLE DkSemaphoreCreate(InitialCount, MaxCount)`<br>`DKHANDLE DkNotificationEventCreate(InitialState)`<br>`DKHANDLE DkSynchronizationEventCreate(InitialState)`<br>`DkSemaphoreRelease(SemaphoreHandle, ReleaseCount)`<br>`BOOL DkEventSet(EventHandle)`<br>`DkEventClear(EventHandle)`<br>`ULONG DkObjectsWaitAny(Count, HandleArray, Timeout)` |
| Streams | 12 | `DKHANDLE DkStreamOpen(URI, AccessMode, ShareFlags, CreateFlags, Options)`<br>`ULONG DkStreamRead(StreamHandle, Offset, Size, Buffer)`<br>`ULONG DkStreamWrite(StreamHandle, Offset, Size, Buffer)`<br>`DkStreamMap(StreamHandle, Addr, ProtFlags, Offset, Size)`<br>`DkStreamUnmap(Addr)`<br>`DkStreamSetLength(StreamHandle, Length)`<br>`DkStreamFlush(StreamHandle)`<br>`DkStreamDelete(StreamHandle)`<br>`DkStreamWaitForClient(StreamHandle)`<br>`DkStreamGetName(StreamHandle, Flags, Buffer, Size)`<br>`DkStreamAttributesQuery(URI, DK_STREAM_ATTRIBUTES *Attr)`<br>`DkStreamAttributesQueryByHandle(StreamHandle, DK_STREAM_ATTRIBUTES *Attr)` |
| Processes | 2 | `DKHANDLE DkProcessCreate(URI, Args, DKHANDLE *FirstThread)`<br>`DkProcessExit(ExitCode)` |
| Object lifetime and serialization | 4 | `DkObjectReference(Handle)`<br>`DkObjectClose(Handle)`<br>`DkObjectsCheckpoint()`<br>`DkObjectsReload()` |
| Time, entropy, and instruction cache | 3 | `LONG64 DkSystemTimeQuery()`<br>`DkRandomBitsRead(Buffer, Size)`<br>`DkInstructionCacheFlush(Addr, Size)` |

The 2014 Haven paper describes a later Drawbridge ABI with 40 downcalls and
three upcalls for initialization, thread startup, and exception delivery.
Bascule documents a related ABI derived from Drawbridge. Its interface includes
`StreamRename`, `StreamEnumerateChildren`, `StreamMapPeBinary`, `AsyncPoll`, and
`AsyncCancel`. Bascule makes I/O asynchronous and gives checkpointing to an
extension. [Haven §3.2](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/osdi2014-haven.pdf#page=4) ·
[Bascule §3.1 and Figure 3](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/bascule_eurosys13.pdf#page=5)

## What the entry counts measure

Drawbridge uses one URI-based stream family for files, pipes, and network
endpoints. Its monitor checks the URI against the application manifest.
WANI opens a counted relative path under a selected input or output grant
or from an authorized directory listing handle through the same import.
File reads and writes use explicit offsets. Standard streams are fixed endpoints
from the launcher and have sequential I/O and a separate output budget. WANI's
file imports return NTSTATUS and write results to checked guest memory. The
broker owns the native handles. [Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI file contract](runtime-design.md#internal-guest-abi) ·
[Standard streams](commandline.md)

Drawbridge has 12 stream calls plus generic object reference and close. Those
stream calls include mapping and accepting a client. Section 4 lists three
attribute and name queries and gives no field layout for `DK_STREAM_ATTRIBUTES`.
`wani_v1` used 12 imports for read-only file and volume metadata alone, including
an identity pair, a file index, storage alignment and compression, and six
volume records. The current ABI uses typed queries for the records and
separate imports for resolving paths or returning names. The directory query returns twelve NT record
classes with their matching and cursor semantics. [Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI record definitions](../src/common/guest_abi.h#L120) ·
[Directory enumeration](directory-enumeration.md#nt-records-and-cursor-semantics)

`DkObjectReference` increments a reference count on a shared object. WANI's
`file_duplicate` issues a second ID that the caller can close independently.
`file_reopen` creates a separate open state for the same file. The WANI deletion
operation also has an explicit lifetime rule. It sets or clears a mark for
removal at the final close, with delete access checked on the supplied handle.
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI handle operations](runtime-design.md#internal-guest-abi)

Drawbridge also provides native virtual memory, threads, waitable objects, child
processes, and object serialization. WANI's worker manages native reservations,
page commitment, and section views in one guest address space. Guest threads
share that address space. WANI's `thread_yield` serves the same scheduling
operation as `DkThreadYieldExecution` and runs locally in the worker. The guest
can also query the current worker's process accounting. The Drawbridge authors
report that an earlier design used 19 calls
by expressing synchronization through pipes. They expanded the interface to
make the LibOS easier to implement and reason about. Entry count alone gives
little information about implementation and review cost.
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI virtual memory](nt-coverage.md#guest-virtual-memory) ·
[WANI process accounting](runtime-design.md#internal-guest-abi)

Drawbridge exposes `DkRandomBitsRead` for entropy. WANI's `random_bytes`
also fills a caller's buffer. One bounded call serves the Win32 system RNG
wrappers and Wine's `ProcessPrng`. The broker uses the Windows system RNG.
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI entropy contract](runtime-design.md#internal-guest-abi)

## ABI consolidation

| `wani_v1` imports | `wani_v2` contract |
| --- | --- |
| `file_set_times`, `file_set_basic` | One `file_set_basic` update. Zero change time and attributes express the timestamp-only operation. The broker checks the live output handle and record before writing. [Update validation](../src/broker/files.cpp) |
| `volume_info`, `filesystem_info`, `volume_space`, `volume_usage`, `volume_device`, `volume_sectors` | One `volume_query` import with typed selectors. Basic capacity and detailed usage retain distinct native queries and results. The combined selector can retrieve volume and filesystem attributes in one request. [Volume contract](runtime-design.md#internal-guest-abi) |
| `file_info`, `file_identity`, `file_index`, `file_storage` | One `file_query` import. The file index and the volume plus 128-bit file identity remain distinct. Alignment and compression are separate selectors. The summary selector can retrieve the records needed for `FileAllInformation` in one request. [File contract](runtime-design.md#internal-guest-abi) |

`path_info` resolves paths from a grant. `path_info_at` resolves paths from
a directory listing handle with a full session ID. Both use the same broker
operation. The stat, case sensitivity, and compression selectors also serve
`file_query`, which queries an already open object. `file_name` returns
variable-length normalized names and can return partial results.
Duplication shares open state and allocates another ID. Reopen creates
independent state under read or metadata rules. Deletion and renaming require
delete access. Resize charges the write budget on extension. Standard streams
retain sequential I/O and separate rights and budgets.
[Broker file operations](../src/broker/files.cpp) · [Standard streams](commandline.md)

## Dispatch size and I/O cost

A request for a single record still takes one broker round trip. The combined
selectors also reduce round trips for callers that need several records.

| Call | `wani_v1` | `wani_v2` |
| --- | ---: | ---: |
| `NtQueryInformationFile(FileAllInformation)` | 3 | 1 |
| `GetFileInformationByHandle` | 4 | 1 |
| `GetVolumeInformationByHandleW` with both output groups | 2 | 1 |

These are source-level counts for successful queries on open handles. The
file summary performs the required native calls in the same order. Win32
handle information includes the volume serial when available. The combined
volume query retains the filesystem query status so the Win32 adapter can
return the volume outputs even if the filesystem outputs fail. The native
queries still run separately inside the broker.
[Guest file and volume adapters](../guest/nt.c) ·
[Broker metadata dispatch](../src/broker/files.cpp) ·
[Wine patch](../patches/wine/0005-batched-metadata.patch)
