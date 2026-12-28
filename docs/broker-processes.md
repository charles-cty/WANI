# Broker and worker processes

One broker owns a process family. Each guest process has one sandbox worker,
one RPC connection and one broker service thread. Guest threads run inside that
worker. Compilation helpers are broker-owned jobs and do not represent guest
processes. The CLI creates the root guest process and remains the broker until
the family has stopped.

The broker process table owns identities, parent relationships, resource
reservations, cancellation and completion. A parent's handle table grants
control of selected children. Closing a process handle releases that grant;
it does not terminate execution. Several siblings and nested descendants can
run at once. The broker bounds live workers and retained completion records.
Guest process IDs increase within the family and are independent of native
Windows PIDs. The initial guest thread ID is one. Native PIDs remain internal
worker facts and can appear in an explicitly requested process report.

Processes pass through preparing, suspended, running, stopping and complete.
Failure before publication rolls back the reservation. Suspension prevents the
first guest instruction. Cancellation is sticky: later resume cannot restart a
stopping process. Completion becomes visible only after descendants, shared
object ownership and resource reservations have been cleaned up. Exit code 259
is an ordinary exit code and is separate from completion.

Root exit cancels and joins the family. A nonroot process exit cancels and joins
its descendants; siblings remain runnable. Explicit termination and deadline
expiry follow the same subtree rule. Cancellation must interrupt image
compilation, native AOT compilation, blocked worker RPC and suspended startup.
No broker registry lock is held while waiting for a worker, compiler or thread.

Worker admission reserves guest memory and handle capacity from family totals.
The worker count also bounds native worker jobs and their host memory limits.
Compiler admission has a separate bounded concurrency limit. Wasm fuel comes
from the process's reserved descendant pool. A child reports its unused execution
fuel once; completion returns that amount and its unused descendant pool.
Write partitions return only their unused capacity. Memory, handle capacity
and worker slots return after cleanup. Failed creation changes no parent
output handles and refunds its reservation.

`--workers` sets the live-process limit, including the root (default 16,
maximum 64). `--memory-mib` and `--handles` are family capacities. A root that
can create processes reserves half for its execution and leaves half available
for worker admission. Each child reserves half of the smaller of its parent's
execution capacity and the remaining family capacity, with a minimum of 2 MiB
and two handles. Capacity returns after cleanup. Nested processes use these
same family counters. They do not establish another independent budget pool.

Each Wasm process that can create children retains half its assigned fuel
for descendants. Creation transfers the smaller of half the calling Store's
remaining fuel and half the process's remaining descendant allowance.
The calling Store retains its execution allowance. Native families use zero
fuel and retain memory, handle, write, worker and deadline limits.

Unspent write credit moves between the file service and the process registry.
Before a child reservation, the broker transfers half the parent's remaining
local credit to the registry. The child receives half the available descendant
credit. The parent can reclaim credit that remains unassigned. Enabling child
creation therefore preserves the single-process write limit. Only unused
verified credit returns after a child completes.

Wasm execution refunds only reported unused fuel. The broker rejects duplicate and excessive reports.
Completed closed guest threads return their remaining fuel before a later
thread or process spawn, so detached thread cleanup does not drain the caller's
execution allowance on each iteration.
An orderly process exit stops further guest execution and reports the calling
Store, completed threads, suspended threads, threads in WANI host calls, and
any unused control-thread reservation. Fuel transfers and publication share
one account lock. Repeated waits collect a balance once. Concurrent exit
requests have one reporter. Epoch interruption stops threads in pure guest
computation. Such interrupted threads do not refund a balance: the engine can
keep its latest fuel counter in a machine register. Traps, deadlines and forced
termination also do not refund unverified execution fuel.
Failed creation refunds its reservation, including fuel. Unused write capacity
returns conservatively; exceptional termination does not refund an unverified
remaining amount.

Native parents prepare PE children for `wani-worker-pe.exe`. Wasm parents
prepare Wasm children or translate PE images before AOT compilation. Both
paths use the same permissions, inheritance, reservations, suspended startup
and cancellation services. Dependencies load through the child's guest mounts.

Each process report record includes `execution_fuel`, `unused_fuel`, and
`fuel_reported`. These fields describe the execution grant and its verified
refund. The descendant pool remains separate. Native records use zero fuel;
no Wasm engine budget applies to native instructions.

Two compilation operations can run concurrently. A queued operation checks
cancellation while waiting. `--host-memory-mib` sets the outer native Job's
aggregate committed-memory limit (default 8192 MiB). All workers, per-process
translation services and their helpers join that Job in addition to their
individual jobs. Worker jobs retain a 512 MiB limit. Compiler jobs retain their
existing limits. The outer Job bounds aggregate host memory and process count.
Initial root AOT preparation runs before family startup in its separate bounded
compiler job. The broker executable itself remains outside these sandbox jobs.

`--process-report PATH` writes a final JSON report with live and peak process
counts, total completions and up to 4096 recent completion records. Older
records contribute to an omitted count. Each record has the guest ID, parent,
native worker PID and exit code. Failed preparation can have native PID zero.
The report also records the outer Job's memory limit, peak committed memory,
total native process count and final active process count. The report is
diagnostic output under launcher authority.

Files, mutants, events, semaphores, named sections and pipes retain separate
per-process grants. A child can reopen a named section within its family.
WaitAll checks readiness and consumes signals or counts under one family lock. Pipe buffers and
message boundaries belong to the family; inherited endpoints retain the same
connection. Closing a writer completes its partial message and releases its
write reservation. Independent families have separate object namespaces. The
process manager owns their family and lifetime; each process holds separate
grants. Object-service coverage remains recorded in the API coverage tables.
One RPC exchange per worker can remain synchronous because each worker has an
independent service thread. A slow child must not stop sibling RPC progress.
File grants use per-session locks. Shared open objects serialize their positions
and operations, with cancellation-aware waits. A blocked output holds no family
file lock, so siblings can use other objects and terminate a waiter independently.
The broker reads native standard-stream types before guest I/O and retains
those facts. Its native standard handles stay fixed for the family lifetime.

Acceptance requires simultaneous siblings, nested creation, mixed Wasm widths,
shared-object contention, isolated child traps, parent exit with live children,
termination of a suspended subtree, cancellation during compilation, resource
exhaustion, failed-create rollback and repeated reclamation. Test barriers must
prove that workers overlap in time. Sequential child creation is insufficient.
