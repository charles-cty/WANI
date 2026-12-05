# WANI and library OS platform interfaces

WANI links selected Win32 and NT services into a WebAssembly guest through its
Wine-based SDK. Drawbridge and Haven place a Windows library OS above a host
interface for native applications. Bascule extends that design with layers that
can intercept the interface. Gramine runs native ELF applications in a Linux
library OS that starts through its Platform Adaptation Layer (PAL).
[WANI host boundary](host-boundary.md#responsibilities) ·
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[Bascule §3.1](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/bascule_eurosys13.pdf#page=5) ·
[Haven §3.2](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/osdi2014-haven.pdf#page=4) ·
[Gramine v1.9](https://github.com/gramineproject/gramine/blob/v1.9/README.rst)

## Interface size

| System | Boundary and count |
| --- | --- |
| WANI `wani_v4` | 74 guest-to-worker function imports and one optional shared memory import. In the Wasmtime workers, the C++ code binds 66 functions and the Rust thread module binds eight. The worker-to-broker protocol has 32 service operations and one session completion operation. [Guest ABI](runtime-design.md#internal-guest-abi) · [Broker protocol](../src/common/protocol.hpp#L13) |
| Drawbridge (2011) | 36 calls from the library OS to the security monitor. The 12 stream calls cover files, pipes, networking, and mappings. [Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) |
| Bascule (2013) | 40 downcalls and three upcalls listed in Figure 3. Extensions can intercept calls in both directions. [Bascule §3.1 and Figure 3](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/bascule_eurosys13.pdf#page=5) |
| Haven (2014) | 40 downcalls and three upcalls at the Drawbridge interface used by the library OS. The shield uses 22 calls across the separate boundary to the untrusted runtime. [Haven §3.2](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/osdi2014-haven.pdf#page=4) · [Haven §4.2 and Figure 3](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/osdi2014-haven.pdf#page=6) |
| Gramine v1.9 | 56 `Pal*` function declarations in the x86 PAL header, including debugging hooks, callback registration, and attestation. This count describes the header presented to the Linux library OS. [Gramine v1.9 PAL header](https://github.com/gramineproject/gramine/blob/v1.9/pal/include/pal/pal.h) |

Each count describes one boundary. WANI counts the imports that Wasm modules
can declare. It groups file and volume record selectors under individual
imports, and the worker can serve an import locally or reuse a broker
operation. For example, `path_info` and `path_info_at` use the same broker
operation, and `section_create` uses the broker only for file-backed sections.
The worker calls the guest's `wani_main` and thread entry exports as part of
Wasm startup, outside the function-import count. The optional single-thread
wasm3 worker rejects `thread_spawn`. Entry counts measure the interface
surface. Implementation cost and isolation depend on the resources and
semantics behind those entries.
[WANI runtime contract](runtime-design.md#internal-guest-abi) ·
[Worker dispatch](../src/worker/main.cpp) ·
[Wasm entry points](../engine/worker/src/lib.rs#L289) ·
[Single-thread wasm3 worker](../src/worker/wasm3.cpp#L101)

## Capability comparison

| Family | WANI `wani_v4` | Drawbridge and Bascule | Gramine v1.9 |
| --- | --- | --- | --- |
| File and directory access | Synchronous reads and writes at explicit offsets under launcher-provided directory grants. The ABI exposes typed file and volume queries, twelve NT directory record classes, range copies, sparse ranges, and distinct duplicate and reopen operations. | Drawbridge uses URI-based streams, a manifest allowlist, and generic name and attribute queries. Bascule adds `StreamRename`, directory enumeration, and asynchronous reads and writes with `AsyncPoll` and `AsyncCancel`. | Typed URI streams cover files, directories, devices, consoles, and pipes. Directory reads return names. The PAL also exposes stream attribute queries and updates. |
| Waiting and threads | Basic thread creation, yield, exit, and waits on one thread handle. Address waits and wakes operate within one guest. File I/O completes synchronously. | Drawbridge and Bascule expose events, semaphores, and `ObjectsWaitAny`. In Bascule, `ObjectsWaitAny` provides the blocking wait for asynchronous I/O and other events. | Thread creation, resume, and affinity operations are available alongside events and `PalStreamsWaitEvents` for readiness on several handles. |
| Processes, IPC, and networking | One guest process per session. Standard streams come from the launcher. The guest can exit and query its own accounting. Child creation, guest-created IPC endpoints, handle transfer across guests, and sockets are outside the ABI. | Drawbridge can create a child and supply streams at creation. It supports pipe and network listener URIs. Bascule also exposes process creation and exit-code queries. | `PalProcessCreate`, named and anonymous pipes, cross-process handle transfer, and a separate socket API with bind, listen, accept, connect, send, and receive. |
| Virtual memory and image loading | wasm32 provides standard linear memory. wasm64 adds native-address reserve, commit, decommit, page protection and locking, plus anonymous, read-only file, and copy-on-write views. `vm_offer` allows the worker to decommit offered private pages under quota pressure. Reuse requires an explicit commit. | Drawbridge supports native page protections, including execute, and stream mappings. Bascule adds `StreamMapPeBinary` and host-to-guest exception delivery. | Native virtual memory allocation and protection, device mapping, and exception callbacks. The PAL loads and relocates the LibOS ELF image. `PalFreeThenLazyReallocCommittedPages` recommits freed pages on access for `MADV_DONTNEED`. |
| Checkpoint and restore | Session cleanup releases resources. The guest ABI has no checkpoint or restore operations. | Drawbridge includes `DkObjectsCheckpoint` and `DkObjectsReload` for object serialization. Bascule implements checkpoint and restore in an extension. | The library OS uses child startup and PAL streams and handles to restore process state, with PAL support for reserving the child's address ranges. |
| Time and entropy | Clock reads include UTC, uptime and a monotonic counter. The ABI also exposes time zone rules, calendar conversion, and bounded system RNG requests. | Both expose system time and random bytes. Drawbridge also exposes thread delay. | `PalSystemTimeQuery` and `PalRandomBitsRead` provide time and entropy. |

[WANI file and memory contracts](runtime-design.md#internal-guest-abi) ·
[WANI directory queries](directory-enumeration.md#nt-records-and-cursor-semantics) ·
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[Bascule §3.1 and Figure 3](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/bascule_eurosys13.pdf#page=5) ·
[Bascule §4.2](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/bascule_eurosys13.pdf#page=8) ·
[Gramine v1.9 PAL header](https://github.com/gramineproject/gramine/blob/v1.9/pal/include/pal/pal.h) ·
[Gramine v1.9 PAL loader](https://github.com/gramineproject/gramine/blob/v1.9/pal/src/pal_rtld.c) ·
[Gramine v1.9 checkpoint code](https://github.com/gramineproject/gramine/blob/v1.9/libos/src/libos_checkpoint.c)

WANI places file authority and quotas in a Windows broker. It runs guest code in
an LPAC worker and uses a Job object for process and memory limits. Drawbridge
filters stream URIs through its security monitor. Haven adds a shield inside an
SGX enclave that validates results from the untrusted host to protect the
application. Gramine provides Linux and Linux-SGX backends, and the PAL header
includes attestation and key interfaces. These boundaries have different trust
assumptions.
[WANI isolation model](../README.md#isolation-model) ·
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[Haven §4.2](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/osdi2014-haven.pdf#page=6) ·
[Gramine v1.9](https://github.com/gramineproject/gramine/blob/v1.9/README.rst)

For CLI workloads that already fit WANI's directory grants, the biggest
capability gap is the combination of asynchronous I/O and waits on multiple
objects. Multi-process applications also need a process lifecycle and explicit
rules for channel creation and handle transfer. Loading existing native
applications adds a separate requirement for an image loader and exception
delivery. WANI's file contract is already more detailed about NT metadata and
directory enumeration than the published Drawbridge stream signatures. The
number of missing NT exports gives little guidance on which host services
those workloads require.
[WANI coverage audit](nt-coverage.md#coverage-audit) ·
[WANI verification scope](verification.md#verification)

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

`DkObjectReference` increments a reference count on a shared object. WANI's
`file_duplicate` issues a second ID that the caller can close independently.
`file_reopen` creates a separate open state for the same file. The WANI deletion
operation also has an explicit lifetime rule. It sets or clears a mark for
removal at the final close, with delete access checked on the supplied handle.
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4) ·
[WANI handle operations](runtime-design.md#internal-guest-abi)

The Drawbridge authors report that an earlier design used 19 calls by
expressing synchronization through pipes. They expanded the interface to make
the library OS easier to implement and reason about.
[Drawbridge §4](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/asplos2011-drawbridge.pdf#page=4)

## ABI consolidation

WANI's `wani_v1` grew from 11 imports at `4683435` to 25 at `5c4684b` and 40 at
`59e74ba` as the SDK added Win32 coverage. At `59e74ba`, 25 imports served
files, directories, and volumes. Twelve of those were read-only metadata
imports. Three more imports served standard streams. The broker protocol had
28 guest-requested operations plus an internal session completion operation.
`wani_v2` consolidated metadata queries and updates and reduced the count to
31 at `c17e0b0`.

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
