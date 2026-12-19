# PAL redesign and delivery plan

WANI provides a small Windows programming environment for selected workloads.
Guest applications see a consistent virtual device. The PAL supplies resource
operations and facts that require the host. The guest SDK supplies NT record
layouts and Windows API behavior. The broker owns resource grants and limits.

## Baseline

The starting revision is `dada5b1`. The counts below include comments and blank
lines in tracked C, C++, Rust, assembly, PowerShell, and patch files. They exclude
third-party sources, generated files, and dependency locks.

| Measure | Baseline |
| --- | ---: |
| Guest code | 5,971 lines |
| Worker, broker, and host code | 7,699 lines |
| Engine code | 1,534 lines |
| Tests | 8,760 lines in 46 files |
| Build and diagnostic scripts under `scripts/` | 638 lines |
| Wine patches | 999 lines |
| Guest PAL function imports | 76 |
| Broker service operations | 32, plus session finish |

The original transport has one request in flight. The guest file and local
handle table, engine thread registry, worker section table, and broker file
table each have separate reference and close paths. The broker table is an
independent authority boundary.

The [verification guide](verification.md) and [benchmark guide](benchmarks.md)
define the existing Windows checks and performance measurements. Use the same
fixtures and measurement options for before and after comparisons. Compare
startup, file transfers, metadata, directory enumeration, threads, and heap
commitment. Record IPC and copy counts when a path changes.

The staged Windows reference build passed all 20 CTest suites in 61.89 seconds
on Windows x64. The run included the performance contract.

## Workload acceptance

| Workload | Required result |
| --- | --- |
| File transform, scan, and copy | Correct bytes and entry metadata under directory grants. Preserve atomic creation and replacement and report failures. |
| Concurrent file processing | Shared open state for duplicates, progress on independent operations, and bounded memory and write use. |
| Overlapped file I/O | A request can remain pending. Completion updates data and status before notification. Cancellation races produce one final result. |
| IOCP | File association, completion keys, user posts, notification modes, single and batch dequeue, close and concurrency rules. |
| Waits and notifications | Events, semaphores, mutexes, WaitAny, WaitAll, timeouts, timers, APCs, and directory changes. |
| Memory and mapped files | Correct mode-specific allocation, protection, aliases, counted process memory transfer, and view lifetime. |
| Images | Validate image layout and query data, then loading and unload, then execution and exception handling. |

Accept a reduced device description when it is consistent with the supported
operations. Test application fallbacks for unsupported optional features.
Use native comparisons for the Windows semantics kept in the contract.

## Delivery and evidence

| Stage | Work and acceptance evidence |
| --- | --- |
| 1. Scope and baseline | Record required workloads, current boundaries, code and test costs, and the Windows reference runs. |
| 2. Virtual device | Replace unnecessary host queries with guest facts or explicit unsupported results. Test consistency across API views. Record deleted selectors and test cases. |
| 3. File PAL | Consolidate overlapping file and volume facts and query paths. Return portable batched directory records. Keep authority, object identity, and atomic operations in the broker and backend. Verify cursor semantics and compare IPC, directory throughput, and net code. |
| 4. Objects and waits | Unify handle lifetimes while preserving the broker capability table, file reopen semantics, and thread budget accounting. Implement events, semaphores, mutexes, atomic WaitAll, timeouts, and signal-and-wait. Verify concurrent close and wait. |
| 5. Requests and transport | Replace the serialized exchange with independently identified submissions, cancels, and completions. Bound buffers and queues, reserve write quota at admission, and drain resources at exit. Verify progress with another request pending. |
| 6. Overlapped I/O | Route synchronous and overlapped I/O through the same request implementation. Implement events, status blocks, explicit offsets, grouped transfers, and cancellation by file, thread, or request as appropriate. Verify close, cancel, and immediate completion races. |
| 7. Completion and notification | Add IOCP, APC delivery at guest thread safe points, alertable waits, timers, and directory subscriptions. Verify notification suppression, overflow, cancellation, and slow consumers. |
| 8. Memory | Report the distinct wasm32 and wasm64 capabilities. Keep full-range preflight for Wasm memory operations. Use native measurements to define counted NT memory transfers. Measure heap cache removal candidates. |
| 9. Shared writable views | Both widths support shared writable anonymous and file views with explicit read-write file authority, cumulative extent charges, section capacity and object limits. Tests cover cross-process visibility, close, unmap, flush, range locks and termination cleanup. wasm32 views replace pages within linear memory; unmap restores accessible private storage. |
| 10. Images | Verify layout and query, loading and relocation, then execution as distinct milestones. Include imports, TLS, unloading, exceptions, and code lifetime where required. |
| 11. Test consolidation | Reuse process execution and test fixtures. Run one native reference per comparable case. Keep separate checks for broker policy, PAL state, and application behavior. |
| 12. Portability proof | Build and run a minimal Linux file backend in WSL with the same core file tests. Check secure opening, metadata, directory batches, and atomic mutations. Document platform limits. |

Stages 8 and 11 can proceed alongside the file and I/O stages. Stage 9 needs
the object lifetime and quota rules. Stage 12 needs the revised file contract.
Record each stage's source changes, worktree test results, code delta, and
remaining limitations in Git. For incompatible internal ABI changes, rebuild
the SDK and tests and keep one supported ABI.

## Work in progress

- Stages 4 through 7 now support mixed waits, guest APC dispatch,
  [overlapped file, device and pipe operations](nt-coverage.md#asynchronous-io-subsystem)
  and automatic IOCP delivery. The broker checks the signal and the first
  wait on a shared object under one lock. Independent disk submissions
  use [transport version 22](runtime-design.md#transport). The Windows
  backend delivers native completion notifications. Directory notifications
  and event-driven pipe readiness remain open.
- Stage 10 queries registered image ranges and names at the PE pointer
  width. Guest file views retain their names until unmap. Native signing
  levels and image extensions remain outside the translated image model.
- The [family ALPC service](nt-coverage.md#family-alpc-ports) uses the
  existing pipe transport. The broker owns endpoint grants, validates
  message lengths and matches requests to replies.

- Stages 1 and 2 began with the baseline and the local disk description.
  `wani_v6` had 67 function imports at that stage. The guest handles device type, remote
  protocol and extended attribute size. The PAL has one sparse control and
  one flush import. Physical capacity, sector details, and the other file
  facts still come from the backend.
- Stage 11 now runs each native Win32 application case once for both guest
  widths. The Win32, directory, and argument suites share process launch and
  timeout handling. The SDK uses a dedicated unresolved symbol in the
  missing import check.
- Stage 3 converges the path query imports and volume capacity records in
  `wani_v6`. The capacity record keeps separate volume and caller limits.
  The SDK formats the three NT size records locally and reports a single
  allocation pool. The Release build passed all
  19 CTest suites in 63.16 seconds, including the unified Win32 comparison and
  the workload performance oracles.
- Stage 8 sampled native current-process transfers with 3, 4, and 5 bytes
  starting 3 bytes before a page boundary. On the Windows validation host,
  both NT APIs copied all 3 bytes for the exact fit. For 4 and 5 bytes,
  an inaccessible source produced a zero count and an inaccessible
  destination produced a count of 3. An attempted write to a native
  destination guard page cleared its guard. The `wani_v6` transfer uses
  the same counted boundary behavior and leaves guest guard protection
  in place. The Wasm bulk copy contract stays separate. The memory snapshot
  includes current and peak charge and mode features.
- Stage 3 also removes LX stat queries in `wani_v6`. The shared stat record
  contains basic file facts, the index, and the object identity. The guest
  builds the NT records and supplies the virtual device fields. Path and
  handle queries share one broker dispatch.

- The mount namespace replaces fixed input/output roots. More specific mounts
  shadow subtrees and later mounts replace earlier mounts at one point. The
  broker shares I/O handles across files, directories and inherited streams.
  Byte transfers use explicit positioning; terminal text has separate calls.
  Open parameters use independent fields. The SDK and Win32Wasmify use one
  matching `wani_v6` ABI. See [mount semantics](namespace.md).
