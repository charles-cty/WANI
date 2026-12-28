# Runtime contract

The [calls and events contract](calls-and-events.md) defines execution direction,
callback lifetime, asynchronous event delivery, and console acceptance checks.

WANI runs wasm32 with standard linear memory and wasm64 with native addresses.
The [native SDK](native-sdk.md) links x64 applications to the same NT services.
The [native PE loader](native-pe.md) maps existing x64 images and binds their
imports to the supported Wine/WANI modules in an LPAC worker.
The [execution modes](execution-modes.md) define the memory capabilities.
The broker owns the [session mount namespace](namespace.md), I/O handles,
permissions and resource accounting. Windows x64 is the implemented host.

The broker launches an LPAC worker with zero capabilities. Two directional
pipes carry bounded requests and responses. A Job object and deadline enforce
process lifetime and memory limits. The worker receives an empty native
environment; the guest environment is a separate startup block.

## Shared state and backend responsibilities

The backends share WANI NT services and broker policy. Wasm uses a static CRT;
native x64 uses Wine CRT DLLs. Each backend supplies instruction execution, memory access,
TLS storage and register-context transitions.

| State | Owner | Backend responsibility |
| --- | --- | --- |
| Image identity, image queries and PEB loader entries | `guest/image.c` | Map each image and register it once |
| Current directory | `guest/nt-namespace.c` | Use the directory buffer referenced by the process parameters |
| Thread handles and cleanup | Guest handle and thread services | Retain execution records until the thread completes and its handles close |
| CRT state | Static Wine CRT on Wasm; Wine PE CRT DLLs on native x64 | Initialize TLS and deliver callbacks with the guest context active |
| Process rights, inheritance, quotas and cancellation | Broker process registry | Prepare the image and select the worker |

The native loader owns mapping and static TLS metadata. Public module records
supply PEB lists, loader address queries and virtual-memory image queries.
Closing a thread handle leaves execution active. Native execution records and
the wait service own separate Windows handles; closed records are reclaimed
after the thread signals completion.

Thread exit sends backend DLL/TLS notifications, runs FLS callbacks, releases
CRT data, and then clears thread objects and activation contexts. Normal PE
entry return runs CRT exit callbacks with the guest TEB and static TLS active,
then sends DLL process-detach notifications. The native TEB fields are listed
in `src/common/native_teb.inc`; the guest build checks their offsets and sizes.

`sdk/build-plan.py` selects the shared static SDK and NT adapter units.
The native package builds complete Wine PE modules through Wine's own build
system. The NT adapter links into the packaged `ntdll.dll`; the worker reads
real exports and the packaged API-set schema. Wasm retains its static SDK
and PE execution adapters.

The native package source identity covers guest code, ABI declarations,
source lists, Wine patches and build generators. CMake and worker startup
require matching package and PAL identities. See the
[native package guide](native-sdk.md#build) for the build steps.

## Internal guest ABI

[`guest_abi.h`](../src/common/guest_abi.h) declares 91 `wani_v6` services.
[`registry_service.h`](../src/common/registry_service.h) declares one more.
All SDK backends share the C++ PAL handlers in `src/worker/services.inc`.
Each backend supplies its own thread
and exit bindings. For Wasm, the Rust thread module binds thirteen imports. The runtime
also binds the `wani_v6.translate` extension for host translation, for a total
of 93 function imports. A module can import shared memory as `wani_v6.memory`
and export it as `memory`; memory is counted separately from functions.
SDK modules use shared memory, atomics and bulk memory for thread support.
Rebuild applications and SDK archives together when changing this internal ABI.
Only `wani_v6` is supported.

| Family | Imports |
| --- | --- |
| I/O objects | `open`, `io_read`, `io_write`, `io_seek`, `close`, `io_duplicate`, `file_reopen`, `io_query`, `path_info`, `file_name` |
| Asynchronous disk I/O | `async_io`, `async_notify` |
| File mutation | `file_copy_range`, `file_set_basic`, `file_delete_pending`, `file_rename`, `resize`, `file_allocate`, `file_set_sparse`, `file_zero_range`, `file_allocated_ranges`, `file_flush`, `file_lock` |
| Directories | `directory_query` |
| Startup and process | `startup_read`, `sdk_abi`, `process_id`, `process_exit_prepare`, `process_exit`, `process_times`, `process_cycles` |
| Child processes | `process_spawn`, `process_query`, `process_resume`, `process_terminate`, `process_close` |
| Registry | `registry_service` |
| Host translation | `translate` |
| Memory | `memory_usage`, `vm_allocate`, `vm_free`, `vm_offer`, `vm_protect`, `vm_pin`, `vm_reset`, `vm_query`, `vm_readable`, `vm_transfer` |
| Sections | `section_create`, `section_map`, `section_unmap`, `section_close`, `section_query`, `view_flush` |
| Object waits | `objects_wait`, `objects_signal_wait`, `wait_alert`, `wait_io` |
| Address synchronization | `address_wait`, `address_wake` |
| Threads | `thread_spawn`, `thread_spawn_suspended`, `thread_resume`, `thread_join`, `thread_id`, `thread_priority`, `thread_yield`, `thread_stack_bounds`, `thread_wait`, `thread_close`, `thread_exit_code`, `thread_exit` |
| Control events | `event_start`, `event_wait`, `event_stop` |
| Shared guest objects | `object_service`, `pipe_service` |
| Terminals | `terminal_read`, `terminal_write`, `terminal_query`, `terminal_set_attributes`, `terminal_set_mode` |
| Clocks | `clock_read`, `clock_wait`, `clock_adjustment`, `clock_zone`, `clock_zone_lookup`, `clock_convert`, `clock_calendar` |
| Text and entropy | `text_convert`, `text_compare`, `text_service`, `random_bytes` |

Most functions return NTSTATUS as an unsigned 32-bit value. Guest pointers use
the module's address width; IDs and bounded transfer counts are 32-bit in both
modes. VM range records contain 64-bit addresses and lengths in both modes.
The header defines the exact signatures, records and selectors.

The Wasm SDK exports `wani_main() -> i32`, invokes a standard C main and
preserves its 32-bit result. Translated PE applications use the SDK adapters
and matching [host translation](host-translation.md) contract. Native PE
applications use the [native loader](native-pe.md) and x64 calls to the SDK.

### I/O and paths

`open(directory, path, path_bytes, options, handle_out)` uses an absolute
UTF-8 guest path when directory is zero. Otherwise it resolves a relative name
from a live directory handle with lookup access. The 24-byte `wani_open_options`
record has independent access, disposition, type, attributes, sharing and flags
fields. The broker rejects unsupported combinations before host opening.
Use `WANI_OPTION_ASYNC` for an overlapped data file. The guest can submit
`async_io(operation, handle, offset, buffer, length, result)` for an
explicit-offset read or write. Supply the write payload on submission.
Append takes a zero offset. On success, `result` receives a ticket.
Use the ticket in place of the handle for collect or cancel, with zero
offset and the read destination or an empty buffer for a write. The
result then supplies the transfer count. See [transport](#transport)
for ticket lifetime and limits.

`io_read(handle, positioning, offset, buffer, capacity, count_out)` and
`io_write(handle, positioning, offset, buffer, length, count_out)` use explicit
positioning selectors. Explicit positioning permits nonnegative byte offsets.
Sequential and append positioning require offset zero. Append is write-only.
Duplicates and inherited handles share broker-owned sequential position.
The explicit synchronous selector also advances that position after a successful
transfer. `io_seek(handle, position)` changes it without I/O. A zero-length
transfer and an EOF read preserve position. EOF returns `STATUS_END_OF_FILE`
with a zero count. Reopened files retain independent positions.

`io_duplicate` shares an open object's state and authority. `file_reopen`
creates an independent file open with permitted read or metadata access.
`close` releases one handle. The object and its locks remain live until all
duplicates and pending transfers release the open. Closed IDs remain invalid for the session.

`io_query(handle, domain, selector, result)` selects object kind, file facts,
or volume facts. Every selector has a fixed result size. Failed queries leave
the result unchanged. Aggregate file and volume records retain their single
broker request. `path_info` performs a temporary metadata open, query and close
within one request and consumes no persistent session handle. A metadata-only
directory handle has no child lookup authority.

`file_name` returns the normalized UTF-16 name relative to the guest drive,
including the mount prefix. `file_rename` accepts an absolute guest destination;
source and destination must belong to the same mount. `file_copy_range`
requires independently authorized source and destination handles and explicit
positions. File mutations retain the supported NT status and accounting rules
in [NT coverage](nt-coverage.md).

`directory_query` returns complete portable entries in batches. The guest
formats NT record layouts. Masks, shared cursors, independent peeks and buffer
boundaries follow [directory enumeration](directory-enumeration.md). Mount-point
entries report the visible mounted object's facts.

### Startup and terminals

`startup_read` supports four selectors:

| Selector | Record |
| --- | --- |
| Arguments | NUL-separated UTF-8 arguments, including argv[0], with count and byte size |
| Environment | UTF-8 name=value strings with a final double NUL; empty means zero bytes |
| Namespace | NUL-terminated current directory followed by NUL-terminated mount paths |
| I/O | Three 32-bit broker handles for stdin, stdout and stderr; zero means unavailable |
| Console | A 32-bit mask for access to the broker's attached console |

Capacity zero queries the record size. An insufficient nonzero capacity
preserves both outputs. The information record is written after the data.
The worker checks startup limits and each destination range.

Standard streams use ordinary I/O handles and are inherited by default. Input
can be a disk file, pipe or console. `--no-stdin`, `--no-stdout` and `--no-stderr`
disable individual inherited streams. Terminal operations use
these same IDs. `terminal_write` uses ANSI or UTF-16 text and counts bytes.
`terminal_read` also accepts ANSI or UTF-16 console input records. Text byte
lengths must match their character width; input record lengths must be multiples
of the fixed 20-byte Windows INPUT_RECORD layout. The records contain no pointers.
`terminal_query` selects mode, code page or screen state.
Raw byte I/O uses `io_read` and `io_write` instead.
`terminal_set_attributes` changes a console output handle's text attributes.
`terminal_set_mode` applies the native input or output mode to a granted console
handle. The host validates mode flags. Redirected handles cannot change a console.
The console association is separate from these streams. Standard stream
redirection and the `--no-stdin`, `--no-stdout` and `--no-stderr` options do not
detach the session from its console. A broker without an attached console
grants no console access. Guest startup creates a local console device handle
for the granted association. Normal children retain the association;
`DETACHED_PROCESS` and `CREATE_NO_WINDOW` children receive none.
The `console_title` service reads current or original titles and changes the
current title through Windows. ANSI and UTF-16 queries use the host API's count,
truncation and conversion behavior. The broker reads each title on demand.
Guest APIs, Wine APIs and both ConDrv protocols use this service. A title
change affects the shared host console, including its other attached processes.
Title transfers are bounded to 65,534 bytes. Query results carry the native
character count and the number of bytes written, including a NUL when Windows
writes one. Successful guest queries preserve the caller's last error.
Console device handles enforce read and write access for both ConDrv protocols.
Closing a duplicate invalidates that handle without detaching the process.
`CREATE_NEW_CONSOLE` is rejected; this service inherits an existing console.
Inherited input waits run on a cancellable broker I/O thread. The worker polls
pending reads between independent broker exchanges, so control handlers can
issue downcalls while the application waits for input.

### Local services

Clock reads return a value and tick rate. Waits use NT intervals or UTC
deadlines. Clock adjustment, time-zone and calendar selectors retain the
records in the ABI header. Text conversion operates on counted buffers;
ordinal comparison supports invariant case folding. Random requests accept
up to 65,536 bytes and preserve the destination on operation failure.

Memory operations obey the selected execution mode. wasm32 allocation is
read-write with automatic placement and release for reuse. Fixed placement
can reuse a released tracked range. Private page protection, decommit, reset
and locking require wasm64. wasm32 also supports read-only, copy-on-write
and shared read-write section views within linear memory.
`vm_transfer` reports counted copies and partial destination prefixes.
`vm_offer` makes idle private pages available for quota recovery; commit is
required before reuse. See [native memory](native-address-memory.md).

Thread operations use independent instances with shared memory and per-thread
TLS and stacks. Thread handles support waits, exit-code queries, duplication
through the guest object layer and close. `thread_yield` is a local scheduling
request. `address_wait` and `address_wake` use a matched address-wait mechanism.
`thread_spawn_suspended` creates a thread before its first guest instruction.
`thread_resume` reports the prior suspended count, initially one or zero.
Arbitrary suspension of a running Store is outside this interface.

An unexpected guest-thread trap ends the worker and reports its diagnostic.
If main traps while guest threads are live, the worker reports that trap before
thread joins. A trapped call can retain guest heap or synchronization locks,
so normal thread cleanup cannot be required to make progress on this path.

`object_service` uses a 20-byte request header. The usual guest result has
16 bytes. `WANI_PORT_REMOVE` returns a 32-byte completion record with the
key, context, information, status and packet ID. The worker converts a
named section grant to guest IDs before it writes the 16-byte result.

### Object waits

The broker owns the family namespace, quota and grant lifetime. The worker
stores one host reference per object ID. Creation, open, inheritance and
final close use the broker channel. Queries, event changes, releases,
timer updates and waits use local host services. A blocked wait holds
neither the channel nor the worker table lock.

`objects_wait` takes up to 64 pairs of 32-bit type and ID fields. The type
selects a family object, thread, child, asynchronous file or ready file.
The worker copies the array once and pins the references. A zero count
requests an alertable delay. Zero ticks poll, negative ticks give a relative
interval and positive ticks give a UTC deadline in NT units. The infinite
flag overrides the interval. WaitAny selects the first ready index. WaitAll
consumes the complete set atomically. A timeout consumes no signals.
`objects_signal_wait` validates both targets before it signals the first
and enters the wait on the second. The host returns NT wait status values,
including the index of an abandoned mutant.

`wait_io` publishes the transitions between zero and one pending request
for an open file description. Aliases share this state. `wait_alert`
publishes a thread's guest APC queue state. A pending APC interrupts an
alertable wait, including an alertable WaitAll. The guest runs callbacks
on the waiting thread after the host returns. The single non-alertable
thread wait also reclaims unused Wasm execution fuel.

Windows uses NT dispatcher objects and kernel wait completion packets.
The creating worker thread takes initial mutant ownership before the broker
publishes its name. The kernel manages recursion and abandonment. A child
completion event becomes ready after the broker records its exit status.
Each thread target uses the host thread handle. For Wasm modules that
can start threads, a dedicated host thread runs the primary guest entry.
The worker joins it before it joins the remaining threads. This lets the
kernel abandon owned mutants when the primary guest calls `ExitThread`.
The SDK still polls the separate guest IOCP queue for packets and free
consumer slots.

A host can implement the same contract with a 32-bit completion word for
each registered wait. For example, a Linux implementation could commit
the selected acquisition under its object lock, publish the result with
release ordering and call `FUTEX_WAKE`. The waiter would use `FUTEX_WAIT`
with the pending value and recheck the word with acquire ordering. Timeout,
cancellation and acquisition must compete for one completion. The word must
stay live until the last publisher releases it. This design requires no
guest pointers to host state and no vector futex operation.

### Completion and notification

A pending asynchronous transfer can reserve an IOCP slot through
`WANI_PORT_POST`. The broker tracks I/O reservations separately from
one-shot wait reservations. Explicit posts cannot use either reservation.
The guest commits the slot when the transfer completes or is canceled.

The guest handles [device controls](nt-coverage.md#device-protocols)
on the same queue as overlapped transfers. Local controls use no native
I/O ticket. The `WANI_VOLUME_WRITABLE` selector of `io_query` returns the
mount policy as a 32-bit value. An inherited local device carries its type,
access and identity. Opening the drive root still requires a mount grant.

`WANI_PIPE_WAIT` checks for a listening instance within the process family.
The broker returns the server timeout in milliseconds in the flags field.
The guest waits between polls. `WANI_PIPE_PEERS` returns the original server
process ID in the object field and the client ID in the flags field.
A pipe transaction writes a complete message before it reads the reply.

`pipe_service` also transports [family ALPC messages](nt-coverage.md#family-alpc-ports).
Port operations use a 48-byte request header and the existing 16-byte result.
A receive returns a 16-byte message header followed by up to 4096 bytes of
data. The broker resolves the port ID in the caller's session and routes
messages only between endpoints in one family.

`WANI_READ_POLL` lets the SDK regain control when standard input is pending.
The SDK can then detect cancellation by thread and ask the broker to cancel
the input operation. The poll flag is local to the worker. Pipe cancellation
releases the interrupted transfer and leaves the endpoint open.

`event_start` starts one dispatcher using a sixteenth of the initial session
fuel reserved before main. Ordinary event handling uses child threads whose
unused fuel returns to that dispatcher. `event_wait` waits on broker-granted
console synchronization objects without taking the RPC lock. `event_stop`
wakes the dispatcher for shutdown. See [calls and events](calls-and-events.md).

## Path resolution

See [the mount namespace](namespace.md) for path syntax, component resolution,
shadowing rules, mount lifetime and access checks. Guest-visible names never expose
native host paths or handles.

## Transport

Transport version 26 uses fixed-width little-endian records. `Request` is
40 bytes, `Response` is 24 bytes, and `Startup` is 3,552 bytes. Startup includes
the 3,452-byte [machine snapshot](machine-profile.md) at offset 100 and carries
artifact size, limits, arguments, environment, address width, SDK ABI,
namespace and inheritance byte sizes, inherited I/O IDs, broker-assigned guest
process ID, console access mask, two wait-only console event grants and one auto-reset event
for disk completions. The worker can signal and wait on the disk event.
The SDK uses `async_notify` to access it without taking the channel lock.
Data follows in artifact, argument,
environment, namespace and inherited-handle order. Inheritance uses a 24-byte
header and 36-byte handle records followed by padded UTF-16 names. Child-create
requests use a 28-byte header and include that bounded inheritance block.
The 24-byte child grant includes a wait-only completion handle. The 32-byte
synchronization grant carries the guest state, a worker handle and its kind.
Repeat opens reuse the worker handle. Only the guest state or child IDs
reach guest memory.

Each worker serializes short request and response exchanges. The broker
returns a session-local ticket for a disk submission. Multiple requests can
remain in flight while the worker uses the channel for other calls. The
Windows backend attaches overlapped file handles to a family completion
port on first use. A dedicated consumer takes the native completion packet
and signals the submitting worker. The data stays in the broker until the
worker collects the ticket. The worker checks the guest output range
before collection.

`async_io` accepts a read, write or append on a granted asynchronous file.
Collect and cancel take a ticket. Collection returns `STATUS_PENDING` until
the packet arrives. A short output buffer preserves the ticket. Cancellation
calls `CancelIoEx` and drains the packet before releasing its buffer.
A transfer that wins the race keeps its actual status and byte count.
The broker reserves write quota on submission and refunds unused bytes on
collection or shutdown. Each worker can hold 128 transfers of at most
65,536 bytes each. Duplicates share a native open. An outstanding transfer
retains the open and its path anchors until collection.

Independent service threads permit different workers to progress concurrently. The
[process manager](broker-processes.md) owns family admission and lifecycle.
Sequence numbers, reserved fields,
operation selectors and payload sizes are validated. Payloads are bounded to
65,536 bytes. Paths are bounded to 4,096 UTF-8 bytes. The worker validates guest
memory before dispatch and checks response sizes before copying. Broker IDs
remain separate from guest-local NT object IDs. Limited section handles are
installed in the worker through the host implementation.

## Verification

The mount suite compares lookup with an independent component-based randomized
reference and checks mounted file workflows and directory identities. Existing
native/guest comparisons cover Win32, NT, streams, threads, memory and process
lifetime. See [verification](verification.md) and [benchmarks](benchmarks.md).

## Current commands

See [the command-line contract](commandline.md) for launch options and startup
behavior, and [AOT cache policies](aot-cache.md) for compile and cache commands.
