# WANI native address memory

The `aot_worker` integration test exercises direct accesses through the
Wasmtime fork in an NT-only LPAC worker. The test maps fixtures at fixed guest
addresses before execution and checks data, stack, and linear growth in
wasm32 and wasm64. The `wani run` path compiles the module in a separate
process with a 30-second compile deadline, then passes the artifact and
address width to the LPAC worker. The session deadline starts when the worker
launches.

The Windows x64 worker runs one guest address space. A guest pointer is the
Windows virtual address used by the instruction. The Wasmtime engine uses a
separate compilation mode for this address model. Its mode and guest address
width must match the AOT artifact before the worker loads it. The broker accepts
Wasm input and passes only output from its compiler process to the AOT loader.

## Effective addresses

| Guest | Dynamic operand | Static Wasm offset | Address range |
| --- | --- | --- | --- |
| wasm32 | Zero-extend `i32` to 64 bits | Add as an unsigned value without 32-bit wrap | `[0, 0x100000000)` |
| wasm64 | Interpret `i64` as unsigned | Add as an unsigned value and trap on 64-bit overflow | Windows user virtual address range |

The wasm32 compiler sign-extends the 33-bit sum of the operand and static
offset. Valid addresses stay in the low 4 GiB. Addresses with bit 32 set
become inaccessible Windows kernel addresses and fault on access. The worker
reserves an inaccessible 64 KiB range at 4 GiB to catch accesses that start
below 4 GiB and cross it. A fixed reservation failure prevents startup.
A preceding Wasm integer operation such as `i32.add` still wraps at 32 bits.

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
accounting. It carves reservations from owned placeholders. Release and unmap
restore the placeholder before another guest allocation can use the range.
Decommit retains the reservation. A new private commit after decommit has
zeroed contents. Section views obey the section's access and share its backing.
Guest memory APIs report the guest VM manager's records.
Anonymous section backing has a separate limit equal to the session's
guest memory budget. The backing consumes this limit until its last
view and handle close. Each mapped view also consumes the guest
commitment budget while it is mapped.

For a read-only file-backed section, the broker validates the file handle
and requested extent. It creates a data section and duplicates only the
map-read right into the worker. The worker receives the installed handle
and length over the channel, then assigns a guest section ID. The broker
charges the grants cumulatively because a worker can retain views after
the section handle closes.

The loader reserves a contiguous window for the module's linear-memory growth.
`memory.size` reports the current size of that window in Wasm pages, including
the inaccessible first page. `memory.grow` commits a suffix and returns the
previous size. Failure returns the all-ones value for the guest address width
and preserves the size. Heap, stack, and additional Win32 mappings share the
guest address space and its commitment budget. Job limits cover the entire
worker process independently of guest accounting.

For bulk memory operations, check byte-length arithmetic and source and
destination access before copying or filling. `memory.copy` allows overlap.
Section views can alias the same bytes. Code generation and optimization must
preserve observable effects across these aliases and the guest memory order.

Shared linear memory uses the same VM manager and serializes growth before
publishing the new size. Atomic loads, stores, and read-modify-write
instructions use native x64 instructions. `memory.atomic.wait32`,
`memory.atomic.wait64`, and `memory.atomic.notify` use the worker's
address wait queue and validate the entire word against guest mappings.
Wasm atomic wait requires shared memory. Notify on readable non-shared
memory returns zero.

A module may import shared memory as `wani_v3.memory` and export it as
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
first successful wait or join collects the unused fuel. Join also closes
the thread handle. Closing a running thread handle retains the thread
until it exits. When main returns, the worker waits for outstanding
threads under the broker deadline. A process exit request from any thread
reports the exit code to the broker and terminates the worker.

## Faults

The VEH attributes an exception using the active guest thread state, the
faulting PC and compiled trap metadata, and the operation and address reported
by Windows. Access violations and guard-page exceptions from a recognized
guest instruction follow the guest fault path. Unknown faults follow host
exception handling. A handler may resume at the faulting instruction only
after resolving the cause. Otherwise the worker transfers control to the trap
path. Guest SEH dispatch is a later extension.
