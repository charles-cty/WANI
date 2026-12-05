# Project performance measurements

The project suite compares native Windows, standard wasm32/Wasmtime, and
wasm64/WANI. It measures AOT preparation, complete sessions, execution cycles,
process-tree resources and detailed heap workloads. Every measured result must
pass a correctness oracle. The suite reports each workload separately.

## Build and run

Use a Windows-local checkout and an initialized Visual Studio PowerShell with
Rust 1.95 or later and the Windows WASI SDK configured in the CMake build.

```powershell
cmake.exe -S . -B build -DWANI_BUILD_BENCHMARKS=ON
cmake.exe --build build -j 4
.\scripts\benchmark.ps1 -BuildDirectory .\build -OutputDirectory .\out\quick
.\scripts\benchmark.ps1 -BuildDirectory .\build -OutputDirectory .\out\full -Profile Full -WasiSdkDirectory C:\Tools\wasi-sdk
```

Each output directory must be new. Quick uses three independent processes per
runtime and workload, with five cycles per process. Full uses seven processes,
17 cycles and up to four times the work per cycle. Full also runs separate resource
sampling and all ten heap scenarios at both widths. Use `-SkipHeap` to omit the
heap sub-suite. `-Samples`, `-Cycles` and `-Workloads integer,file-64k,threads-4`
select a smaller experiment. Cycle zero is retained as warmup and excluded from
steady-cycle summaries. Full is a larger finite workload, not an hours-long soak.

## Coverage

`benchmarks/workloads.psd1` defines the workload IDs, sizes and work units.
`benchmarks/workloads.c` is compiled from the same source for all three runtimes.

| Group | Cases and scope |
| --- | --- |
| Compilation | A small direct-ABI module and a larger Win32 SDK module, each at both widths |
| Startup | Empty Win32 program and zero-byte direct-ABI file transform |
| Computation | Dependent integer arithmetic, floating-point reduction, branches and indirect calls |
| Memory access | Sequential bytes and a deterministic permutation over a 1 MiB buffer |
| Host calls | Repeated `GetCurrentThreadId` through the guest SDK and runtime import |
| Broker and files | 64-byte and 64 KiB reads/writes, random 4 KiB reads, metadata queries, file mapping and scans |
| Threads | Fixed total work split over one, two or four threads; sequential thread create/join |
| Synchronization | Uncontended critical sections, four-thread shared-counter contention and two-thread wait/wake round trips |
| Allocation | Repeated large zeroed allocations; allocation/free followed by idle intervals |
| Mixed work | File reads and text histograms |
| End-to-end I/O | Uppercase transformation of 0 B, 4 KiB and 8 MiB inputs with 16 KiB transfers |
| Heap detail | Existing shrink, free, single, untouched, zero, full, survivors, private, small and pressure scenarios |

Thread cycle timings include creation and join. They measure finite parallel
tasks, not an established thread pool. File read cases include seek, read and byte
reduction; they are not isolated NT syscall measurements. Mapping includes map,
scan and unmap. The host-call case stays in the worker; small file reads exercise
the broker channel. The permutation is deterministic, not a hardware-random
latency test. The empty case's internal interval measures timer/dispatch overhead;
use its session time to assess startup.

The uppercase native baseline calls the same WANI file authority directly. The
Win32 workloads use native Windows APIs in the native build and the guest SDK in
Wasm builds. These comparisons include the respective API and runtime costs.
They do not give an isolated estimate of the effect of pointer width.
Native code uses MSVC; guest code uses LLVM and then Cranelift. Differences in
optimization and code generation are part of the result, even with the same C
source. A faster arithmetic case does not establish an engine-wide speedup.

The optional wasm3 worker has no broker selection path and accepts a narrower
single-thread contract. This suite does not label it as a complete WANI runtime.
File mapping runs on native and wasm64 only; wasm32 standard mode does not support
this API. The workload manifest records this capability restriction.

## Keep compilation separate

The suite uses a fresh private [AOT cache](aot-cache.md):

1. `wani compile --cache off` measures compilation with no cache lookup or store.
2. An untimed `compile` prepares each module in the new cache directory.
3. All timed guest executions use `run --cache require`.
4. The runner rejects an execution metric that reports compilation or a cache miss.

The user's default cache has no effect on the result. A hit still includes reading
and hashing the compiler/module, DPAPI authentication, loading the artifact and
creating a fresh worker. Internal cycle timings exclude these startup operations.
C-to-Wasm compilation is a build step outside measurement.

## Results and interpretation

| Artifact | Contents |
| --- | --- |
| `metadata.json` | Configuration, compiler build information, CPU/OS/power plan, source and binary hashes; completion time only after success |
| `sessions.csv` | Per-process wall time, job CPU, peak job commit, faults, I/O accounting, process count and broker phase metrics |
| `cycles.csv` | Every normal execution cycle, including warmup, work units and checked checksum |
| `summary.csv` | Median, minimum and maximum of independent processes' warm-cycle means; work units per second |
| `session-summary.csv` | Per-case medians for complete sessions and compilation |
| `records/` | Original binary cycle records and resource-run working-set time series |
| `heap32/`, `heap64/` | Detailed heap records, metrics and metadata in Full |

`wani-measure` creates a Windows job and attaches the target at process creation.
Wall time covers creation through root-process exit. Job accounting includes the
broker, worker, compiler when used, and any descendant processes. User and kernel
CPU time can be coarse for small workloads. I/O byte counters can include pipes
and cached I/O; they do not measure physical disk traffic. Page faults include
soft faults. Peak job commitment is distinct from resident memory.

Full adds a separate resource run with 5 ms polling. Its working-set metric is the
maximum observed sum of live processes' working sets. Shared pages can be counted
more than once, brief peaks can be missed, and sampling has overhead. Inspect
`working_set_samples` and `working_set_sample_failures`; a failed sample makes
the estimate incomplete. Resource-run wall times are kept separate from normal
performance samples. Use ETW for scheduling, hard faults or detailed attribution.

Inputs are deterministic. `benchmarks/oracle.cs` computes expected results using
closed-form sums, explicit modulo arithmetic and a separate byte-translation
oracle. Record decoding, output checks and file hashing occur outside the timed
process. The workload's required API error checks remain inside its execution.
The runner removes old result files before each invocation.

Cases and runtime order rotate between independent samples. File caches remain
warm, writes are buffered, and the suite makes no cold-disk or durability claim.
An independent process is the statistical sample; cycles within it are correlated.
Three or seven samples support exploratory medians and ranges, not reliable P99
estimates. There is no overall score or automatic regression threshold. Run paired
before/after trials on the same machine before assigning a small change to code.
Fuel remains enabled for both Wasmtime paths. Numeric gas budgets across different
engines are not equivalent work measures.
Use `-SourceRevision` to record the tested Git revision when the Windows build is
a staged copy. Binary and source hashes identify uncommitted changes independently.
`performance_contract` runs all workload oracles in CTest when benchmarks are enabled;
it checks output completeness and cache use, with no speed threshold.

## Remaining scope

The suite covers current core execution paths. Large external applications,
multi-session load generation, long-duration retention, SIMD-heavy workloads,
terminal interaction and cold storage need dedicated workloads. A full run does
not establish performance for APIs that its workloads do not exercise.

## Historical measurement

[evidence/benchmark.csv](evidence/benchmark.csv) contains the earlier
2026-11-12 interpreter results. Those samples precede the current Wasmtime paths,
AOT caching and this measurement schema. They are historical evidence and must
not be used as the current runtime baseline.
