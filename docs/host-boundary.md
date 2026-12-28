# Host abstraction boundary

The [execution modes](execution-modes.md) fix wasm32 to standard linear memory
and wasm64 to native addresses. Host buffer access must use the selected
memory model. A wasm32 pointer is an offset, never a host pointer.

WANI provides an explicit host boundary half a level above NTAPI. It uses a
bounded subset of NT semantics to become more platform neutral, contain Windows
implementation details, and preserve the Windows execution path's performance.
The boundary uses existing NT operations, status values, and records as its
contract. New services extend the supported NT subset when a caller needs them.

The [machine profile](machine-profile.md) separates guest system defaults from
host execution mechanisms. Resource identity can be scoped to a process family;
sector constraints, capacity, access, and live state remain provider properties.

See the [PAL comparison](pal-comparison.md) for the Drawbridge interface list
and a comparison of WANI with Drawbridge, Bascule, Haven, and Gramine.
The [PAL roadmap](pal-roadmap.md) defines the target file boundary and the
workloads used to decide which services must cross it.

For coverage work, group NT entry points and information classes by operation
family. For each family, trace the Wine exports to their NT dependencies and
record the supported parameter modes in the [coverage table](nt-coverage.md).
Reuse a host service when it already expresses the operation. Add an import for
a distinct capability with fixed-width values, bounded buffers, and explicit
authority. This follows the WALI approach of a narrow WebAssembly host interface
while keeping WANI's operations above the native syscall layer.

## Responsibilities

The [calls and events contract](calls-and-events.md) defines downcalls, upcalls,
guest callbacks, and the required asynchronous console execution rules.

Win32 applications call the WINE functions linked by the guest SDK. The guest
NT adapter accepts WINE calls and implements
TEB and last-error state, path aliases, and the supported NT calling conventions.
It reduces those calls to `wani_v6` services through Wasm imports or native calls. Guest pointers and
callback addresses remain in guest memory.

The worker checks guest memory, links imports, and transports bounded requests.
The broker owns authorization, shared file positions, guest handle identity and lifetime, handle limits,
cumulative write accounting, and maximum file extent. These rules remain in
common code and apply to every host implementation.

The host implementation owns native file objects, secure relative path opening,
directory cursors, synchronous I/O, channels, worker creation, deadlines, and
native memory and process limits. The Windows backend installs limited section
handles in the worker and transports their numeric values in broker responses.
PEB access, job objects, Windows headers, and architecture-specific startup
stay inside the Windows implementation.
The Windows command-line entry point converts host paths and arguments before
entering the common session code.

Host services are linked at build time. Direct calls use owned opaque objects
and caller-supplied buffers. The worker links the internal guest ABI and uses
the transport records to send requests to the broker.

The worker resolves [typed wait targets](runtime-design.md#object-waits)
locally. A host supplies atomic acquisition and blocking for these targets.
The guest ABI exposes object IDs and wait results. Host handles, wait queues
and notification words stay inside the implementation.

The worker also serves clock reads locally. The host contract supplies a time
value and its tick rate. The guest builds NT time and counter outputs from
those values.

## Source boundary

| Code | Responsibility |
| --- | --- |
| `guest/nt-*.c`, `guest/process.c`, and `guest/error.c` | Guest NT reduction and guest state |
| `src/common/guest_abi.h`, `src/common/pal_binding.h` | Service contract and target binding |
| `src/worker/main.cpp`, `src/worker/transport.cpp` | Startup validation and broker communication |
| `src/worker/pal.cpp`, `src/worker/services.inc` | Shared service handlers and dispatch table |
| `src/worker/wasm.cpp`, `engine/worker/` | Wasm imports, AOT execution and thread support |
| `src/worker/native.cpp`, `guest/native-entry.c` | Native SDK entry and C service calls |
| `src/broker/files.*` and `src/broker/session.*` | Authority, accounting, and session dispatch |
| `src/host/*.hpp` | Build-time host contract using existing WANI and NT values |
| `src/host/windows/` | Windows objects, file operations, channels, processes, entry points, and startup |

File objects own their native resources and authority anchors. Guest handle IDs
are separate broker values. Opening validates and resolves the path in one
operation; failure leaves the destination object unchanged. The broker validates
rights, transfer bounds, offsets, quotas, query classes, and masks before host
I/O. The implementation returns the operation's NT status and bounded count.
Failed reads and writes return zero bytes; a directory buffer-overflow warning
can return a partial record. Worker channel endpoints are borrowed for the process
lifetime, so NT-only startup needs no global destructor registration.

## NT contract

NTSTATUS remains the operation-result vocabulary. File metadata retains NT time
units and attribute meanings. Directory queries retain twelve supported NT
information classes, UTF-16 masks and names, and fixed-width linked records.
Windows fills the transport buffer directly through the native directory query.
Another host must produce the same selected record formats.
File identity uses an opaque volume and file pair. A host with a different
filesystem can supply the pair from its own object identifiers.

The host contract carries fixed-width records and opaque object owners. Native
pointers, handles, `OBJECT_ATTRIBUTES`, security descriptors, APCs, and SDK control
structures stay inside the host implementation. The guest adapter validates or
reduces their guest forms. Unsupported calls return explicit errors.

The guest reports ordinary files and directories as local disk objects. It
answers device type, remote protocol, and extended attribute size queries
within the SDK. That device description also applies to basic file stat
records. The backend supplies file identity, timestamps, sizes, and link
counts for the actual object.

Reads, writes, and file range copies use explicit nonnegative offsets and
complete synchronously. A range copy uses two open file capabilities. The
broker checks both and charges the destination write budget. File positions
and NT offset sentinels remain in the guest adapter. Directory state belongs
to each opened directory object. Captured
masks, restart, continuation, queries without cursor updates, end-of-search
statuses, and buffer boundaries follow the [directory contract](directory-enumeration.md).

## Host differences

Each host must resolve requests from an authorized root, reject link traversal,
and preserve the authority of an opened object during use. Path validation and
opening form one host operation; checking a string and reopening it later is
insufficient. A writable mount permits creation, mutation, and removal of
ordinary objects inside the root. The Windows backend checks the link count
of an existing file before granting a data-write open. Select a trusted output
directory whose objects other host principals cannot relink during execution.

The Windows implementation retains ancestors without delete sharing and blocks
their rename. File share masks control concurrent data and delete opens.
Explicit write sharing permits independent writers; byte-range locks coordinate
their access. Share masks do not increase the rights of either open handle.
Another host must preserve these namespace and access guarantees.

Case-insensitive lookup, conflicting names on case-sensitive filesystems,
non-Unicode host names, unavailable creation times and attributes, sharing, and
external namespace changes require explicit treatment by each new host. Missing
guarantees must be rejected or resolved in that implementation before support is
claimed. Directory order and concurrent changes retain the documented live
filesystem behavior; enumeration is not a snapshot.

Windows x64 remains the only implemented host. A separated boundary establishes
an implementation contract; support for another operating system requires its
own implementation and acceptance tests.

## Performance and verification

For an existing operation, preserve or reduce the number of guest calls, IPC
round trips, native I/O calls, and file-content copies. Read and write
must not acquire new heap allocations. Directory records remain batched and use
the caller's output buffer. Existing metadata queries remain aggregated behind
one guest request.

The Windows build uses direct calls and link-time optimization. File and
directory implementations consume the existing ABI types. This controls
abstraction cost on Windows; the cost of
emulating NT behavior on another host depends on that host's mechanisms.

Acceptance includes the existing native/WASM integration tests, quota and
authority boundaries, stale handles, overlapping guest buffers, zero-byte I/O,
short transfers, directory masks and cursor state, worker interruption, and
deadline cleanup. Performance checks cover complete sessions, small requests,
and directory enumeration. Generated reports and probes stay in build or
temporary directories. See [verification](verification.md) and
[benchmarks](benchmarks.md).
