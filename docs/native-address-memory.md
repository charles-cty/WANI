# WANI native address memory

This contract applies only to wasm64. wasm32 uses
[standard linear memory](execution-modes.md).
The [semantic differences](wasm-semantics.md) define compatibility limits and
the rules for optimization, empty accesses, and host memory faults.

The `aot_worker` integration test exercises direct accesses through the
Wasmtime fork in an NT-only LPAC worker. The test maps fixtures at fixed guest
addresses before execution and checks data, stack, and linear growth in
wasm64. The `wani run` path compiles the module in a separate
process with a compile deadline selected by `--timeout-ms` (30 seconds by
default), then passes the artifact and address width to the LPAC worker.
The session deadline starts when the worker launches.

The Windows x64 worker runs one guest address space. A guest pointer is the
Windows virtual address used by the instruction. The Wasmtime engine uses a
separate compilation mode for this address model. Its mode and guest address
width must match the AOT artifact before the worker loads it. The broker accepts
Wasm input and passes only output from its compiler process to the AOT loader.

## Effective addresses

| Guest | Dynamic operand | Static Wasm offset | Address range |
| --- | --- | --- | --- |
| wasm64 | Interpret `i64` as unsigned | Add as an unsigned value and trap on 64-bit overflow | Windows user virtual address range |

Ordinary loads and stores use the effective address directly. The Windows page
tables enforce commit state and access permissions. Execution accepts only
Windows user addresses supported by the processor and operating system. The
LPAC process boundary protects the broker and other host resources even if a
guest accesses worker internals. Keep broker handles and application resource
grants outside the worker.

## Reservations and backing

Windows x64 uses 4 KiB protection and commit pages and a 64 KiB allocation
granularity for reservation bases and section offsets. The Wasm page used by
`memory.size` and `memory.grow` is 64 KiB. Keep those units distinct at API
boundaries. `[0, 64 KiB)` stays inaccessible. The SDK links static data at
64 KiB and places the stack after the data.

The VM manager owns guest reservations, backing, section views, and quota
accounting. Automatic requests smaller than 2 MiB use 2 MiB placeholder batches.
The manager splits these batches into exact allocation or view extents. Fixed
addresses and larger requests reserve their requested extent. Release and unmap
restore the placeholder and merge adjacent free extents. The free address pool
retains at most 32 MiB and 64 extents; excess extents return to Windows. Active
allocations and the linear window are outside this free-pool limit. Retained
placeholders prevent other host allocations from taking those addresses;
evicted addresses can be used by Windows again. `GuestVm::pool_usage` reports
reserved bytes, free pool bytes, region counts, system reservations and reuse.
Decommit retains the reservation. A new private commit after decommit has
zeroed contents. Section views obey the section's access and share its backing.
Guest memory APIs report the guest VM manager's records.

Private allocations retain logical guest execute permission. `PAGE_EXECUTE`
and `PAGE_EXECUTE_READ` use physical `PAGE_READONLY` storage;
`PAGE_EXECUTE_READWRITE` uses physical `PAGE_READWRITE` storage. Query and
protection return the logical values. Windows retains enforcement of data
access, commitment and guards. Queries and previous-protection values reflect
the clearing of a consumed `PAGE_GUARD`. Guest x86 code executes through
translation into Wasm; the x86 byte storage has no host execute permission.

`WANI_VM_ADDRESS32` constrains an allocation or section view to the 32-bit
address range. For section views the worker removes this flag from the
protection word and applies the limit to the page-rounded view.
The VM checks the complete extent and passes an address requirement to Windows
for automatic placement. The PE adapter uses it for null-address PE32
allocations, including implicit reservation with `MEM_COMMIT`, and for PE32
section views even when the SDK uses 64-bit pointers.
Embedded translators query this VM state for access and instruction fetch,
so SDK allocations and protection changes need no second registration.

Anonymous section backing has a separate limit equal to the session's
guest memory budget. The backing consumes this limit until its last
view and handle close. Each mapped view also consumes the guest
commitment budget while it is mapped.

For a file-backed section, the broker validates the file handle and requested
extent. Read-only and copy-on-write sections receive map-read authority.
Shared writable sections require a read-write handle in a writable mount and
receive map-read and map-write authority. Their full extent consumes write
budget, including any file extension. The worker receives the installed handle
and length over the channel, then assigns a guest section ID. The broker
charges the grants cumulatively because a worker can retain views after
the section handle closes.

File section capacity, handle grants and VM views have separate limits. Closing
a view releases its VM commitment. Closing a file section does not refund the
broker's cumulative capacity or writable-extent charge. Shared stores remain
visible across independent processes until each view is unmapped.

The loader reserves a contiguous window for the module's linear-memory growth.
`memory.size` reports the current size of that window in Wasm pages, including
the inaccessible first page. `memory.grow` commits a suffix and returns the
previous size. Failure returns the all-ones value for the guest address width
and preserves the size. Heap, stack, and additional Win32 mappings share the
guest address space and its commitment budget. Job limits cover the entire
worker process independently of guest accounting.

The SDK can offer complete unused private pages through `vm_offer`. Under
commitment pressure, the VM manager decommits offered pages before failing a
reserve, commit, linear growth or view mapping. The SDK must claim the bytes
with a commit operation before it accesses them again. A successful claim
removes the offer under the same VM lock. A failed claim leaves its target
offered. The manager excludes that target during pressure recovery. Heap block
headers and pages shared with live payloads are never offered. This protocol
does not call guest code or acquire the guest heap lock from the VM manager.

For bulk memory operations, check byte-length arithmetic and source and
destination access before copying or filling. `memory.copy` allows overlap.
Zero-length operations still validate both endpoints. The linear window and
live native allocations include their one-past-end address for this check.
Same-view copies use `memmove`; potentially aliased views use a source snapshot.
Section views can alias the same bytes. Code generation and optimization must
preserve observable effects across these aliases and the guest memory order.

Shared linear memory uses the same VM manager and serializes growth before
publishing the new size. Atomic loads, stores, and read-modify-write
instructions use native x64 instructions. `memory.atomic.wait32`,
`memory.atomic.wait64`, and `memory.atomic.notify` use the worker's
address wait queue and validate the entire word against guest mappings.
Wasm atomic wait requires shared memory. Notify on readable non-shared
memory returns zero.

A module may import shared memory as `wani_v6.memory` and export it as
`memory`. The worker creates one backing allocation for this import.
Each instance bound to that memory uses the same virtual address and
observes the same current size.

Modules that import `thread_spawn` use a mutable `__stack_pointer` of the
guest address width and export `wani_thread_start(i32, ptr) -> i32`.
The worker uses `InstancePre` to create a store and instance for each
secondary thread. The module's start function runs per instance. SDK tools
must initialize shared static data only once. LLD shared-memory linking does
this with passive data segments and an atomic initialization guard.
The AOT compiler rejects active data segments in modules that can spawn.

The worker commits a 64 KiB guest stack per secondary thread with an
uncommitted page below it. When the module exports LLD's
`__wasm_init_tls`, `__tls_size` and `__tls_align`, the worker places the
aligned TLS block above the stack and initializes it before calling the
thread entry. Up to 32 secondary threads can be outstanding.
Spawn transfers half of the caller's remaining fuel to the new store. The
first successful wait or join collects the unused fuel. A completed closed
thread returns its unused fuel before a later thread or process spawn, or when
another thread handle closes. Join also closes
the thread handle. Closing a running thread handle retains the thread
until it exits. A raw `wani_main` return waits for outstanding
threads under the broker deadline. The C SDK exits the process when C `main`
returns. A process exit request from any thread
reports the exit code to the broker and terminates the worker.
Before termination, the runtime prevents further Wasm entry and uses epoch
checks to stop computation in other Stores. It reports verified unused fuel
from the process account ledger. A running Store interrupted at an engine
checkpoint refunds zero because its current counter may be register-local.
Blocked WANI host calls, completed and suspended threads can refund their
published balances. Forced termination and unexpected traps do not refund
unverified fuel.

## Faults

The VEH attributes an exception using the active guest thread state, the
faulting PC and compiled trap metadata, and the operation and address reported
by Windows. Access violations and guard-page exceptions from a recognized
guest instruction follow the guest fault path. Unknown faults follow host
exception handling. A handler may resume at the faulting instruction only
after resolving the cause. Otherwise the worker transfers control to the trap
path. Guest SEH dispatch is a later extension.

For native execution, the VEH records the first recognized guest fault in fixed
host storage: exception code, instruction address, native thread ID, read/write
operation, operand address, Windows page state and protection, and in-page I/O
status when present. The handler does not allocate, format text, or acquire VM
or heap locks. It queries Windows page information without reading guest bytes.
After execution fails and guest threads finish, the runtime adds a `VEH:` line
to the normal error diagnostic. Unknown host exceptions continue to host
handling. Page state is sampled at the fault; Windows may already have cleared
a guard bit, and another thread can change mappings. The exception code still
identifies a guard fault. This diagnostic does not retry instructions or add
guest exception dispatch.

Host copy, fill, and wait-word helpers have local SEH boundaries. They convert
faults in the specified guest operands to access errors without unwinding
through Rust or protected caller frames. Faults outside those operands continue
through host exception handling. A late mapped-file I/O fault can leave partial
writes. These helpers do not retry or create backing storage.
