# Execution modes

Use `run-native` for an x64 executable linked with the [native SDK](native-sdk.md).
Use `run-pe` for an existing x64 PE image with the
[native PE loader](native-pe.md). Both paths retain the LPAC process boundary.
The following two modes apply to `run`. The Wasm module's memory address width
selects its execution mode. There is no mode override or fallback.

wasm32 uses standard Wasm instructions and linear offsets. WANI section imports
add aliases and read-only views inside that memory. wasm64 extends the memory
semantics to native addresses. See
[Wasm semantics and native memory](wasm-semantics.md) for the differences.

| Property | wasm32: standard linear memory | wasm64: native addresses |
| --- | --- | --- |
| Engine | Upstream Wasmtime | WANI Wasmtime fork |
| Guest pointer | Unsigned linear memory offset | Guest process virtual address |
| Worker | `wani-worker32.exe`, standard Windows runtime | `wani-worker.exe`, NT-only runtime |
| VM allocation | Read-write, automatic placement or reuse of a released range, reserve and commit together | Reservations, commitment and fixed addresses |
| Protection, decommit, reset and page locking | `STATUS_NOT_SUPPORTED` | Supported subset in the SDK guide |
| Section mappings | Read-only, copy-on-write and shared writable views within linear memory | Anonymous, read-only, copy-on-write and shared writable file views |

Both workers run in an LPAC with zero capabilities and use the same broker
protocol and resource grants. The standard worker loads the Windows libraries
required by upstream Wasmtime. The wasm64 worker imports only `ntdll.dll`.
The native SDK DLL uses the host Windows runtime for execution services;
guest calls remain bound to Wine/WANI implementations.

## Native x64 execution

`run-native` starts an SDK-linked EXE. `run-pe` maps an existing PE32+ x64
image and resolves its imports through built-in Wine/WANI modules before
application DLLs. Both paths use the shared CRT, NT services, process registry
and broker authority. Native instruction execution uses memory, handle,
write, worker and deadline limits; Wasm fuel applies only to `run`.

The native PE loader supports static TLS, DLL callbacks and C SEH through
native register contexts. C++ exception dispatch and direct-system-call
programs remain outside the supported contract. See the
[native PE guide](native-pe.md) and the
[shared runtime rules](runtime-design.md#shared-state-and-backend-responsibilities).

## Standard memory

All offsets below `memory.size * 65536` are accessible for reads and writes,
except writes to active read-only section views.
This includes the first page and storage returned to the allocator. Null is
the SDK's null pointer value, but direct Wasm access to offset zero does not
trap. Host imports check ranges against the current linear memory length.

`VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)` allocates
zeroed storage within linear memory. Fixed placement can reuse a released
tracked allocation at a 64 KiB aligned offset. Separate reservation or
commitment and other private protections are unsupported. `VirtualFree` with
`MEM_RELEASE` returns an allocation for reuse. It does not shrink linear memory
or revoke access. A later allocation clears the reused storage.

`VirtualQuery` describes linear memory and its allocation extents as committed
read-write storage. Active section views report their mapped protection and
`MEM_MAPPED`; other ranges
report `MEM_PRIVATE`. Freed storage remains accessible. There are no
inaccessible reserved pages within linear memory.

Section views replace backing pages inside this window.
Anonymous and writable file sections support aliases and cross-process
visibility. Views use automatic placement or a released tracked range and
64 KiB aligned file offsets. Read-only views reject writes; copy-on-write
views retain private changes. Unmapping
restores zeroed private storage without changing the linear memory length.
Direct Wasm access to the old range remains valid.

The memory budget limits total linear memory length, including static data,
the first page, stacks and free storage. `memory.grow` uses ordinary Wasm rules:
failure preserves the length and returns `-1`. Release does not lower memory
usage or its peak. Growth outside the allocator remains separate from its
allocated ranges. Secondary thread stacks have no guard pages.

The SDK uses imported shared memory, atomics and bulk memory. A standard
runtime must implement these features to run SDK programs. Host threads use
separate instances and share memory. TLS and stack pointers remain separate.
Wasm atomic wait/notify and the WANI address-wait imports each use their own
matching wait/wake pair. Raw modules can use unshared or module-defined shared memory when they do not
spawn threads. A module-defined shared memory must declare a maximum within
the session budget. The host memory allocator enforces that budget on imported
shared memory growth, including direct `memory.grow` instructions.

## Native memory

wasm64 uses the [native address contract](native-address-memory.md). The linear
window, private allocations and section views share one guest address space
and commitment budget. Access can succeed outside the linear window when the
address belongs to a valid mapping.

## Porting

A new host can implement WANI imports on a standard wasm32 runtime without
changing instruction execution. The Windows standard worker links unmodified
upstream Wasmtime to verify this requirement. It must preserve this memory
contract and the common file, thread, handle and resource rules.

wasm64 requires native-address execution and corresponding platform memory
and fault services. AOT artifacts are specific to the engine, mode and host
target. Recompile the source Wasm on the target host. The launcher selects the
worker before loading the artifact and rejects a width or artifact mismatch.
