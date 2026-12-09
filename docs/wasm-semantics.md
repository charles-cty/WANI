# Wasm semantics and native memory

WANI has two execution contracts. wasm32 uses linear offsets on unmodified
upstream Wasmtime. Section imports add aliases and read-only backing pages.
wasm64 extends the memory semantics
to support native virtual addresses. Compatibility and performance remain
design goals for both contracts. Native memory support does not make arbitrary
standard wasm64 modules interchangeable with WANI wasm64 programs.

## Standard wasm32

Pointers are linear memory offsets. Wasm instructions check the linear memory
boundary, including zero-length bulk operations. Offset zero is accessible
when the memory is nonempty. Growth preserves existing bytes and adds zeroed
bytes. WANI allocation and release use this memory without changing instruction
execution. Active section views can alias storage or reject writes through
Windows page protection. A direct write to a read-only view traps even when
its offset is inside the linear boundary. Unmapping restores zeroed writable
storage. Unsupported Windows memory operations return explicit errors.

This claim concerns the supported Wasm features. It does not imply support for
every Wasm proposal, WASI, or every Win32 API. WANI imports, entry points,
thread initialization, and resource limits remain part of the application ABI.

## Native wasm64 differences

| Property | Standard memory64 | WANI native memory |
| --- | --- | --- |
| Address | Offset within one linear memory | Worker process virtual address |
| First 64 KiB | Accessible within the memory length | Inaccessible to nonempty accesses |
| `memory.size` | Linear memory boundary | Size of the linear window, including its inaccessible prefix |
| Access beyond that size | Trap | Allowed in an accessible native guest mapping |
| Protection and commitment | Bytes within the memory are readable and writable | Protection and commitment can restrict access |
| Different addresses | Different bytes | Section views can alias the same storage |
| Memory growth budget | Implementation resource limit | Shared with other guest mapping commitments |

Ordinary Wasm control flow, arithmetic, calls, tables, and type checks retain
their Wasm rules. Address-plus-offset overflow, atomic alignment, and data
segment source bounds retain explicit checks. An active data segment must fit
inside the initial linear window. The native extension applies to memory
destinations and accesses; it does not relax data segment or table bounds.

Guest mappings are the supported native address domain. Direct instructions
are enforced by Windows page tables. Host imports and bulk helpers also check
the VM manager's records. Access to worker internals lies outside this contract;
the worker must be treated as fully compromisable. The broker process remains
the authority boundary.

## Memory operation rules

Nonempty host accesses validate the complete range and its permissions before
touching guest bytes. Arithmetic must not wrap. Mapping changes through WANI
are serialized with these accesses. Zero-length operations do not dereference
memory, but their endpoints must be in the closed interval of the current
linear window or a live native allocation, including its one-past-end address.
Released placeholders and arbitrary out-of-range endpoints are rejected.
The inaccessible linear prefix is valid only for an empty operation.

Bulk copies preserve the original source bytes when ranges overlap, including
aliases through different section views. Copies within one view use `memmove`.
Copies between potentially aliased views use a temporary snapshot. That path
can fail if the snapshot cannot be allocated. Preflight failure leaves the
destination unchanged. An I/O fault during access can leave partial writes;
the operation is not a transaction and is not automatically retried.

Bulk preflight rejects guard pages without consuming their guard state. A direct
access can raise a guard fault and let Windows clear that state. Applications
must account for this difference when they use native page protection.

Direct guest accesses do not acquire the VM manager lock. Applications must
synchronize access with release, decommit, protection changes, and unmapping.
Mapped file content and availability can also change outside the VM manager.

## Fault handling

The native worker already installs a host VEH. It uses the faulting PC and
engine trap metadata to recognize guest instructions and enter the Wasm trap
path. It records the first recognized fault and adds its code, PC, thread,
operation, address, page state and protection to the execution error. See
[native address memory](native-address-memory.md#faults) for diagnostic limits.
Guest `AddVectoredExceptionHandler` and guest SEH remain unsupported.

Host memory helpers use a narrow SEH boundary for guest data accesses. Only
read/write access violations, guard faults, and in-page errors whose address
belongs to the specified guest operand are converted to access errors. Other
exceptions continue through host exception handling. This boundary does not
unwind through Rust frames. It does not commit pages, clear protection by
policy, or retry instructions. Host bugs remain fatal.

## Compatibility and performance policy

The native compiler preserves observable guest accesses with volatile memory
operations. Remove an optimization restriction only after tests establish that
aliases, faults, and memory ordering remain correct. Successful accesses do
not go through VEH; exceptions are the cold path. Host bulk operations keep
their full-range validation and avoid snapshots when one view contains both
ranges.

Source-language rules still apply. In particular, a runtime cannot repair a
source compiler transformation based on C or C++ undefined behavior. Programs
that access section aliases must make those effects visible to their source
compiler, for example through appropriate volatile accesses and synchronization.
Standard Wasm optimization tools can assume linear memory bounds and independent
offsets. Validate such tools against the native extension before using their
output. Passing WANI tests is not a claim of full standard memory64 conformance.

Regression checks cover both sides of the boundaries: zero and nonzero lengths,
endpoints at and beyond an allocation, source and destination failures, virtual
overlap and section aliases, protection faults, and unchanged output after a
preflight rejection. The standard wasm32 path provides a reference for shared
semantics. Performance claims require workload measurements; fewer checks alone
do not establish a faster implementation.

See [execution modes](execution-modes.md), [native address memory](native-address-memory.md),
and [verification](verification.md) for the ABI and test entry points.
