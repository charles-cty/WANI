# Verification

The validation target is Windows Server 2025 x64 build 26100 with MSVC 19.44,
PowerShell 7.4 or later, and Windows WASI SDK 34. Dependency revisions are pinned
in CMake and the build script. Source, build, and dependency directories must
use Windows-local paths.

The [execution modes](execution-modes.md) define separate memory contracts.

The [process contract](broker-processes.md) defines family admission and cleanup.
`process_registry` checks identity, grants, reservation rollback, suspended
cancellation and compiler admission. `multiple_workers` checks overlapping
mixed-width siblings, nested termination, root exit, shared-file contention,
handle closure, worker exhaustion, blocked output and compiler cancellation.
The [process validation report](validation-broker-processes-2026-12-08.md)
records the integration results and their coverage limits.

Memory regression tests also cover private reservation above the commitment
quota, external allocation and raw linear growth under heap cache pressure,
failed claims that retain their offers, bitmap page boundaries, concurrent claim
and reclamation, mixed discard protection, bounded Placeholder retention and
batch reuse. Native AOT fault tests require structured VEH diagnostics for direct
access and guard faults; preflight bulk failures must not report a hardware fault.

`runtime` checks unshared and module-defined shared memory allocation, growth, reuse, offset
overflow and access to offset zero on upstream Wasmtime. `guest_sdk` checks
imported shared memory, concurrent host allocation and guest growth, and rejection
of native-only VM operations.
`wasm64_guest_sdk` and `aot_worker` check native mappings and page faults.

### Device controls and image queries

On December 19, 2026, DTrace captured seven native command-line runs.
The sample included x86 and x64 builds of `cmd`, `fc` and `where`, plus
x64 `jq`. The syscall arguments below use the low 32 bits of the code
and size fields. WOW64 had converted the console descriptors to the
kernel caller width at the probe. The probes read message headers and
lengths and omitted random output data.

| Control code | Calls | Observation |
| --- | ---: | --- |
| `0x500016` | 63 | Console messages for code page, mode query and update, language, screen information and title. Mode requests on redirected handles could fail. |
| `0x500023` | 7 | The server ID query used an eight-byte output buffer. Successful calls reported zero bytes in the status block. |
| `0x390008` | 1 | The x64 `jq` request had no input and returned 48 bytes. |

The class 14 memory query used a 24-byte record and a zero selector at
the x64 probe. A separate native check found an empty extension on the
main image. The SDK uses that result for registered translated images.
The PE tests check classes 0, 2, 3, 4, 6 and 14 at both record widths.
They also check short buffers, the final image byte and image removal.

The [device tests](../tests/sdk-devices.c) also exercise controls outside
the trace sample. These include volume enumeration and GUID lookup, storage
descriptors, write policy on nested mounts, file identity after reopen,
mapped names after handle closure, and synchronous and overlapped pipe
transactions. The completion checks cover APC delivery, an event with
packet suppression, cancellation and final close. The broker object tests
check isolated pipe names, wait without connection and original peer IDs
after inheritance. At `0dbb938`, the device test passed ten consecutive
runs on each of the wasm32 and wasm64 SDKs. The test used a read-only
drive root and a writable output mount.

All 39 Windows CTest cases passed across the regression run and retest.
At `0dbb938`, 38 cases passed and the compiler deadline check in
`aot_cache` was intermittent. The small zero module could finish before
the deadline thread ran. Revision `754d4f1` uses the existing ABI test
module for this check. The one-millisecond deadline and required compiler
diagnostic are unchanged. The cache test then passed ten consecutive
runs and a parallel run with three other cases.

### NT bindings and disk I/O

On December 19, 2026, the Windows build at `13effb2` passed all 39 CTest
tests. The run used two jobs with `process_creation` in a separate pass.
Both SDK tests verified all [102 traced names](../tests/nt-workload-20261217.txt)
against the PE export catalogs. See [NT coverage](nt-coverage.md#native-trace-boundaries)
for the difference between name coverage and supported parameter layouts.

The two `nt_compat` tests, `file_authority` and `object_authority` each
passed five consecutive runs. The [overlapped disk test](../tests/sdk-async.c)
also passed ten consecutive runs per width. It accepts either a completed
read or a canceled read when cancellation races with the last packet.
It checks the byte count, data, completion key and original request address
in both cases.

### Memory boundaries

The [semantic contract](wasm-semantics.md) has additional boundary checks:

- `runtime` executes the same zero-length `memory.copy`, `memory.fill`, and
  `memory.init` fixtures in both widths, at the linear end and one byte beyond.
- `native_virtual_memory` checks empty native endpoints, released storage,
  arithmetic overflow, and source/destination preflight failures. A matrix of
  overlap directions, offsets, and lengths compares same-view and aliased-view
  copies with an independent source-snapshot model.
- `win32_application` checks counted process memory transfers in both guest
  widths. Exact boundary fits complete, unreadable sources leave the destination
  intact, and destination faults return a count for the bytes copied.
- `native_virtual_memory` checks helper access faults and guard faults, and
  confirms that host output faults propagate. `aot_worker` checks the helper
  fault boundary in the NT-only worker and alias visibility in raw Wasm under
  the optimizing compiler.
- Both SDK suites check heap shrink and reuse, fixed-capacity heaps, shared
  arenas with independent owners, and structured allocation/reallocation/free
  sequences across alignment and page boundaries. `wasm64_guest_sdk` also
  checks commitment reduction, decommitted page state, pressure recovery, and
  unchanged live data after failed allocation or recommit. Repeated bursts also
  check sparse cache reuse, eviction, and bounded retained commitment. Existing thread
  checks exercise concurrent heap operations.
  The committed reuse cache is checked at 8, 32, 64, and 128 MiB quotas, including
  pressure eviction, zero-fill on reuse, and allocation with no budget for an
  optional trailing commit.

| Requirement | Implementation and tests |
| --- | --- |
| wasm32 and wasm64 execution | `runtime`: compiled guests in both widths, checked entry signature, malformed headers/sections, unknown imports |
| Authenticated AOT reuse | `aot_cache`: policies, cached execution, content/compiler invalidation, both widths, tampering, substitution and concurrent publication |
| AOT native address execution | `aot_worker`: separate compiler, fixed native addresses, access and guard traps, fuel, and artifact address-width validation in the LPAC worker |
| NT-only worker | `worker_dependencies`: only NTDLL imports, link-map checks; worker checks loaded modules before and after execution |
| NT-only AOT worker | `aot_worker_dependencies`: only NTDLL imports, link-map checks, and PE protection flags |
| Native address management | `native_virtual_memory`: reservation conflicts, placeholder reuse, decommit and recommit, protection, section aliases, and concurrent commitment quota. `win32_application`: native VM operations, lock and unlock page ranges, including invalid ranges and repeated locks |
| Process sandbox | `worker_sandbox`: LPAC file, process, and handle access checks in both worker launch paths, automatic and fixed mappings, and map-read only access to a broker-granted private file section |
| Controlled host NT reuse | Windows backend uses relative `NtCreateFile`, `NtReadFile`, and `NtWriteFile`; ordinary host errors pass through as NTSTATUS |
| Explicit host boundary | Common broker and worker use `src/host/*.hpp`; Windows objects, startup, and execution mechanisms stay in `src/host/windows/`. See the [boundary contract](host-boundary.md) |
| Internal guest ABI | `wani_v6`, width-specific guest pointers, bounded sequenced records, typed metadata selectors, combined records compared with their individual queries in `runtime` |
| File capabilities | `file_authority`: rights, explicit writer sharing, default share restrictions, stale handles, traversal, alternate streams, junctions, hard links, concurrent directory replacement, zero-byte extent and offset boundaries, unaligned UTF-16 masks, rejected-query cursor preservation, and range-lock quota and lifetime |
| Section views and metadata | `file_authority`: file extent, page quota, and native section rights. `wasm64_guest_sdk`: fixed addresses, partial tail pages, alias lifetime, copy-on-write isolation, protection, placeholder reuse, section query rights and lengths, anonymous and file view flushes, and broker grant limits |
| Shared file state | `shared_file`: native and both guest widths compare independent writer lock conflicts, adjacent ranges and release. Native and wasm64 also check mapped changes across processes, view lifetime, persistence and lock cleanup after forced termination. `file_authority` checks writable section authority, extent growth and cumulative capacity charges |
| C type and variadic boundaries | `c_runtime`: fixed Windows types, the Wasm C data model, explicit variadic integer types followed by string pointers, numeric boundary output and system error messages |
| Guest threads and synchronization | `guest_sdk` and `wasm64_guest_sdk`: NT and Win32 creation, process access checks, thread IDs and exit codes, exact query buffer sizes, affinity validation, scheduler yields, timed waits, TEB and TLS isolation, critical sections, concurrent heap use and writes through duplicate file handles, and process exit from a secondary thread. `aot_worker`: Wasm atomic wait and notify across threads |
| Memory and execution bounds | `runtime`: invalid pointers, exact memory-growth boundary, gas exhaustion, wall-clock timeout during execution and indefinite sleep |
| Resource accounting | Handle count, cumulative writes and file extent checked in `file_authority`; worker has one-process and 512 MiB job limits |
| Session cleanup | `process_lifecycle`: worker death, broker death, independent session survival, twelve interrupted-startup cases; atomic job assignment removes the creation/assignment gap |
| Native hardening | `stack_cookie` checks valid and corrupted cookies; PE checks verify ASLR, DEP, and absence of writable executable sections |
| Execution without administrator authority | `unprivileged_runtime`: Win32 example under a medium-integrity restricted token with administrator membership disabled |
| Native PE execution | `native_pe`: existing x64 PE imports bind to Wine/WANI, including guest NT and loader calls, TLS callbacks, inline TEB and PEB access, application DLLs, ordinal and forwarded exports, delay imports, file mounts and explicit load failures. See [native PE execution](native-pe.md). |
| Win32 application | `win32_application`: compare one native run with wasm32 and wasm64 builds of the same sources, including file I/O, policy, heap, virtual memory, and guest CPU accounting |
| Command-line interfaces | `arguments`, `commandline`, `streams`: native comparison, UTF-8 and size boundaries, disk stdin queries, seeking and copy-on-write mapping, binary stdout, separate stderr, exit values, quota, broken pipe, timeout |
| Process image name | `win32_application` compare `ProcessImageFileName` buffer sizing, query rights, and `UNICODE_STRING` layout with native Windows |
| Guest SDK delivery | `guest_sdk` and `wasm64_guest_sdk` compile and run both standard `main` forms and check output preservation on link and entry-point errors |
| Guest C runtime | `c_runtime` compares native Windows, wasm32 and wasm64 allocation, strings, formatting, scanning, files, errno, threads, locale, constructors and exit behavior. `text_service` checks NLS queries and malformed records against Windows |
| API families | `native_api_coverage`, `guest_sdk`, and `wasm64_guest_sdk` check module lookup, message formatting and resources, time and path boundaries, process parameter ownership, recursive heap locks, suspended thread start, mutex abandonment, debug event continuation, and byte pipe round trips. Pipe checks include buffer wrap, writes larger than buffer capacity, nonblocking capacity boundaries, reconnect state, empty reads and cancellation. `process_creation` checks all parent/child width combinations; `activation_context` compares external manifests with native Windows, while the SDK suites check PE resource manifests. |
| Console upcalls | `control_events` sends real Ctrl+C through a pseudoconsole and generates Ctrl+Break from its attached launcher, for native Windows and both Wasm widths. It checks independent thread/TLS/LastError state, reverse handler order, changes to registration during dispatch, ignore-state restoration, repeated delivery, SIGINT/SIGBREAK, default exit, and handler downcalls during blocked input. Supplied PE executors test PE32 and PE32+ callback arguments and context lifetime; translated x86 instruction execution requires separate translator validation. |
| Functional workload | `runtime`: Win32 binary transform checks all bytes in 5-byte and 200,003-byte cases; existing output remains unchanged on refusal |
| Performance baseline | Native and WASM builds of the same transform; verified outputs, full-session time, process-tree peak commit, warm-up and repeated runs |
| Windows delivery | Windows-local build and direct build-output execution |
| Complete WINE file, volume, memory, process, sync, and bcryptprimitives translation units | `prepare-wine.ps1` copies the full pinned sources and applies the reviewed patches |
| Expanded NT file operations | `win32_application` compare file metadata, timestamp suppression across duplicate handles, seek, resize, flush, direct NT offsets, append, POSIX deletion, output truncation, replacement by rename, deletion by path, and file copy progress and cancellation with native Windows. The suite also checks short range copies, EOF, and file positions. `file_authority` checks resize rights, range copy rights, and write quotas |
| Volume capacity | `directory`: native, wasm32, and wasm64 volume queries check allocation geometry, caller and volume free-space fields, and short and oversized buffers |
| Directory enumeration | `directory`: native, wasm32, and wasm64 direct NT comparisons, including queries that preserve a shared cursor. Native and wasm32 Win32 tests check the scanner against a filesystem listing. Guest policy tests check heap exhaustion and recovery and reparse denial |

The [calls and events validation report](validation-calls-events-2026-12-08.md)
records the API and console results, supported modes, evidence, and scope limits.

Timing-based startup interruption supplements the atomic creation contract.
The LPAC tests exercise specific Windows object access checks. A read grant
also permits an existing hard link in that directory. The broker treats the
granted names as the authority boundary.

The `wani run` SDK path supports wasm32 and wasm64 on the validated Windows x64
build, including threads with shared memory. The AOT tests also run
freestanding guests at explicitly mapped addresses. Full WINE integration,
existing PE applications, GUI, dynamic translation, replay, and process
cloning require separate work.

## Run the checks

From a Windows-local checkout, run the standard build to configure Release mode,
build the runtime and guests, and execute all test suites:

```powershell
.\scripts\build.ps1 -WasiSdkDirectory 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
```

To repeat the suites against an existing build and export a report into its
build directory:

```powershell
ctest.exe --test-dir .\build --output-on-failure --output-junit "$PWD\build\test-results.xml"
```

From a Windows-local checkout, run the SDK checks with `zig cc` against an
existing build.

```powershell
$sdkTestOptions = @{
    BuildDirectory = '.\build'
    WasiSdkDirectory = 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
    ZigExecutable = 'C:\Tools\Zig\zig.exe'
}
.\tests\sdk.ps1 @sdkTestOptions
```

The CTest `guest_sdk` suite runs the same checks with Clang and `wasm-ld` from
Windows WASI SDK 34. See [NT coverage](nt-coverage.md) for the supported API
contract.

The [benchmark guide](benchmarks.md) describes compilation, cached sessions,
execution cycles and resource measurements. With `WANI_BUILD_BENCHMARKS=ON`,
`performance_contract` checks all 24 workload oracles and complete result sets
for the supported native/wasm32/wasm64 combinations.
Its retained samples measure the low-level WANI file guest.
The [heap reclamation guide](heap-reclamation.md) provides a separate repeated
allocation benchmark with guest commitment and guest-phase elapsed time.

## Measure NTAPI output dependencies

Run [the standalone probe](../scripts/probe-ntapi.ps1) in elevated x64
PowerShell with DTrace enabled. It starts the specified native executable
suspended, enables the output substitution probes for its PID, and resumes
it. It reads the rules directly from `RulesPath` and records rule hits during
each experiment.

```powershell
$probeOptions = @{
    Executable = 'C:\work\application.exe'
    Arguments = @('--input', 'C:\work\input data.bin')
    WorkingDirectory = 'C:\work'
    RulesPath = 'C:\work\rules.json'
    OutputDirectory = 'C:\work\ntapi-results'
}
.\scripts\probe-ntapi.ps1 @probeOptions
```

Use a new result directory for each experiment. It contains the binary
standard output and error streams, substitution events, and `report.json`.
Standard input comes from `StandardInputPath` when supplied and reaches EOF
otherwise. Use `TraceBufferMiB` to increase the buffer size if DTrace reports
dropped records.

The rules file is a JSON array of records with these fields.

| Field | Value |
| --- | --- |
| `Name` | Unique name for the result |
| `Api` | Exact name of a DTrace `syscall` function |
| `MatchArgument`, `MatchValue` | Optional zero-based syscall argument index and exact unsigned value |
| `BufferArgument`, `LengthArgument` | Zero-based argument indexes for a writable user-mode output buffer and its capacity in bytes |
| `Offset`, `Width`, `Value` | Byte offset, field width of 1, 2, 4, or 8, and an unsigned value that fits the field. Use a decimal string for integers outside the JSON parser's signed 64-bit range |

Use rules for fields that the syscall fills synchronously on
`STATUS_SUCCESS`. The probe checks the supplied capacity before changing
the field. It records a change when the new value differs from the original.

Each rule runs three times by default. The default test runs the program once
without tracing or output changes. That run must exit successfully. The test
compares the exit code and both output streams with that run.

Supply `TestWorkload` to test each effective substitution directly. The
callback receives `ExitCode`, `TimedOut`, `StandardOutput`, and
`StandardError`. The stream properties are file paths. Return one Boolean.
Use `PrepareWorkload` to reset inputs before each run.

A changed output that fails the workload test indicates a dependency. A rule
that changes the output and passes in every run is recommended for the tested
workload. A rule with no effective substitution yields `Inconclusive`.
The probe reruns multiple passing rules together and reports
conflicting rules that target overlapping fields in the same buffer.

The probe measures the selected process's Windows syscalls. With WANI, this
means the Windows calls issued by the launched process. DTrace changes
selected output data after the syscall completes. The original NTSTATUS and
kernel side effects apply.

## Embedded LastError storage, 2026-12-06

The SDK exposes `wani_swap_last_error_storage` for execution engines that keep
their own guest TEB. The selected field is per thread. Binding copies no value;
null selects the SDK TEB. The caller restores the previous selection before
releasing its storage.

The global SDKs were rebuilt for wasm32 and wasm64. The extended
`tests/sdk-entry.c` ran twice at each width on the Windows WANI v5 runtime,
with AOT caching disabled and a 256 MiB quota. All four runs returned zero.
The checks cover direct field writes, SDK writes, nested selection and
restoration, preservation of the default TEB value, and a child thread with
independent selection and default LastError. The test uses the explicit
`wani_main` entry and checks repeated SDK initialization as well.

The PE integration fixture exposed an internal WINE path that still used the
header's inline TEB accesses. Closing an invalid handle updated the SDK TEB
instead of the selected field. `0010-last-error-storage.patch` routes internal
GetLastError and SetLastError calls through the SDK implementation. The extended
entry test now includes that invalid-handle path. Both rebuilt SDK widths passed
twice on Windows after the patch. Upstream WINE sources remain unchanged.
