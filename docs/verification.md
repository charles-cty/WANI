# Verification

The validation target is Windows Server 2025 x64 build 26100 with MSVC 19.44,
PowerShell 7.4 or later, and Windows WASI SDK 34. Dependency revisions are
pinned in CMake, submodule entries and `sdk/wine-revision.txt`. Source, build
and dependency directories must use Windows-local paths.

The [execution modes](execution-modes.md) define separate memory contracts.

The [machine profile tests](machine-profile.md#verification) cover the declarative
schema, host observations, NLS scopes, and resource identity. The native and
Wasm guest tests also reopen files through scoped volume GUID paths.

The [process contract](broker-processes.md) defines family admission and cleanup.
`process_registry` checks identity, grants, reservation rollback, suspended
cancellation and compiler admission. `multiple_workers` checks overlapping
mixed-width siblings, nested termination, root exit, shared-file contention,
handle closure, worker exhaustion, blocked output and compiler cancellation.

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

## Backend coverage

`tests/backends.ps1` names the Windows reference separately from each WANI
backend. Configure `WANI_NATIVE_SDK` to build and test native execution.

| Target | Execution |
| --- | --- |
| `windows-reference` | Direct Windows EXE |
| `wasm32` | `wani run` with a wasm32 SDK module |
| `wasm64` | `wani run` with a wasm64 SDK module |
| `wani-native` | `wani run-native` with an SDK-linked x64 EXE |
| `wani-native-pe` | `wani run-pe` with an ordinary x64 PE |

`c_runtime` and `control_events` use the configured backend matrix.
`native_crt` and `native_control_events` run the native paths separately.
`execution_targets` compares binary output, read-only mounts, handle limits
and exact write-quota boundaries on all four WANI targets.

`native_sdk` checks TLS, APCs, wait objects and thread lifetime. It closes
running thread handles, verifies that they still occupy execution slots,
and checks quota recovery after completion. `native_pe` checks module and
image queries, PEB current directory state, TLS/FLS cleanup, exit callbacks,
C SEH filters and `finally`, and suspended native child startup.
`sdk_architecture` checks source-plan parity, real Wine PE package files and
SDK identity changes. Native PE fixtures check data exports, multi-level
forwarders and UCRT register save and restore. A Windows reference run supplies expected behavior; it
counts separately from WANI native execution.

## Device controls, image queries and NT bindings

The [device tests](../tests/sdk-devices.c) cover console messages, volume
enumeration, GUID lookup, storage descriptors, nested mount write policy,
file identity after reopen, mapped names after handle closure, and synchronous
and overlapped pipe transactions. Completion checks include APC delivery,
event notification with packet suppression, cancellation and final close.
The same tests check explicit numbered NT mounts, absent devices, native pipe
aliases, GUID file opens, DOS device names, and extended literal file names.

The translated PE tests check memory information classes 0, 2, 3, 4, 6 and
14 at both record widths, including short buffers, the final image byte and
image removal. Native PE tests check that loader and memory queries use the
same registered module identity.

Both Wasm SDK suites compare the [traced NT names](../tests/nt-workload-20261217.txt)
with their export catalogs. The [NT coverage guide](nt-coverage.md#native-trace-boundaries)
distinguishes exported names from supported parameter layouts. The
[overlapped disk test](../tests/sdk-async.c) accepts completed or canceled reads
when cancellation races with the final packet, and checks the data, count,
completion key and original request address in both cases.

## Memory boundaries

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
| Resource accounting | `file_authority` checks handle counts, cumulative writes and file extent. `process_registry` and `process_creation` check family reservations and refunds; worker jobs have a 512 MiB limit and the family Job enforces aggregate limits |
| Session cleanup | `process_lifecycle`: worker death, broker death, independent session survival, twelve interrupted-startup cases; atomic job assignment removes the creation/assignment gap |
| Native hardening | `stack_cookie` checks valid and corrupted cookies; PE checks verify ASLR, DEP, and absence of writable executable sections |
| Execution without administrator authority | `unprivileged_runtime`: Win32 example under a medium-integrity restricted token with administrator membership disabled |
| Native PE execution | `native_pe`: Wine/WANI import binding, module/image queries, PEB directory state, TLS/FLS and CRT exit callbacks, C SEH, application DLLs, ordinal and forwarded exports, delay imports, mounts and suspended child execution. See [native PE execution](native-pe.md) |
| Native compatibility contract | `native_package` and `native_package_identity`: required exports, ordinary dependency closure, Wine stub rejection and deployed DLL identity. `native_pe_inspector`: static inspection, mount priority, API sets, forwarding and deferred dependencies |
| Native C++ and identity | `native_cxx3`, `native_cxx4`: cleanup, rethrow, mixed metadata, cross-DLL propagation, TLS and termination. `native_identity`: virtual identity and token claims. `native_whoami`: installed utility and command-processor child execution |
| Win32 application | `win32_application`: compare one native run with wasm32 and wasm64 builds of the same sources, including file I/O, policy, heap, virtual memory, and guest CPU accounting |
| Command-line interfaces | `arguments`, `commandline`, `streams`: native comparison, UTF-8 and size boundaries, disk stdin queries, seeking and copy-on-write mapping, binary stdout, separate stderr, exit values, quota, broken pipe, timeout |
| MUI resources | `native_mui`: Windows reference comparison, language-specific messages, strings and named resources, UI language fallback, resource checksum matching, servicing checksum differences, malformed satellites, cached resource lifetime, command processor output and mount access |
| Process image name | `win32_application` compare `ProcessImageFileName` buffer sizing, query rights, and `UNICODE_STRING` layout with native Windows |
| Guest SDK delivery | `guest_sdk` and `wasm64_guest_sdk` compile and run both standard `main` forms and check output preservation on link and entry-point errors |
| Guest C runtime | `c_runtime` compares the Windows reference and all configured WANI backends for allocation, strings, formatting, scanning, files, errno, threads, locale, constructors and exit behavior. `text_service` checks NLS queries and malformed records against Windows |
| API families | `native_api_coverage`, `guest_sdk`, and `wasm64_guest_sdk` check module lookup, message formatting and resources, time and path boundaries, process parameter ownership, recursive heap locks, suspended thread start, mutex abandonment, debug event continuation, and byte pipe round trips. Pipe checks include buffer wrap, writes larger than buffer capacity, nonblocking capacity boundaries, reconnect state, empty reads and cancellation. `process_creation` checks all parent/child width combinations; `activation_context` compares external manifests with native Windows, while the SDK suites check PE resource manifests. |
| Console upcalls | `control_events` sends real Ctrl+C through a pseudoconsole and generates Ctrl+Break from its attached launcher on the Windows reference and all configured WANI backends. It checks independent thread/TLS/LastError state, reverse handler order, changes to registration during dispatch, ignore-state restoration, repeated delivery, SIGINT/SIGBREAK, default exit, and handler downcalls during blocked input. Supplied PE executors test PE32 and PE32+ callback arguments and context lifetime; translated x86 instruction execution requires separate translator validation. |
| Functional workload | `runtime`: Win32 binary transform checks all bytes in 5-byte and 200,003-byte cases; existing output remains unchanged on refusal |
| Performance baseline | Native and WASM builds of the same transform; verified outputs, full-session time, process-tree peak commit, warm-up and repeated runs |
| Windows delivery | Windows-local build and direct build-output execution |
| Complete WINE file, volume, memory, process, sync, and bcryptprimitives translation units | `prepare-wine.ps1` copies the full pinned sources and applies the reviewed patches |
| Expanded NT file operations | `win32_application` compare file metadata, timestamp suppression across duplicate handles, seek, resize, flush, direct NT offsets, append, POSIX deletion, output truncation, replacement by rename, deletion by path, and file copy progress and cancellation with native Windows. The suite also checks short range copies, EOF, and file positions. `file_authority` checks resize rights, range copy rights, and write quotas |
| Volume capacity | `directory`: native, wasm32, and wasm64 volume queries check allocation geometry, caller and volume free-space fields, and short and oversized buffers |
| Directory enumeration | `directory`: native, wasm32, and wasm64 direct NT comparisons, including queries that preserve a shared cursor. Native and wasm32 Win32 tests check the scanner against a filesystem listing. Guest policy tests check heap exhaustion and recovery and reparse denial |

Timing-based startup interruption supplements the atomic creation contract.
The LPAC tests exercise specific Windows object access checks. A read grant
also permits an existing hard link in that directory. The broker treats the
granted names as the authority boundary.

The `wani run` SDK path supports wasm32 and wasm64 on the validated Windows x64
build, including threads with shared memory. The AOT tests also run
freestanding guests at explicitly mapped addresses. Native PE execution supports the documented x64 subset; translated PE
execution uses the separate [host translation contract](host-translation.md).
Broader Wine/API coverage, additional C++ exception ABIs, GUI services, replay and
process cloning require additional implementation and tests.

## Run the checks

From a Windows-local checkout, run the standard build to configure Release mode,
build the runtime and guests, and execute all test suites:

```powershell
.\scripts\build.ps1 -WasiSdkDirectory 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
```

To include native execution, add
`-NativeSdkDirectory C:\Temp\wani-sdk` to the build command. Install the
[native SDK build tools](native-sdk.md#build) and create that Windows-local
output directory first. CMake generates the SDK there when required.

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

## Native PE repair acceptance, 2026-12-28

The installed `whoami.exe` version `10.0.26100.32684` passes default execution,
`/user`, `/USER`, `/groups`, `/priv` and `/all`. The command processor also
starts `whoami` and `whoami /all` with the default native PE family budget.
The image SHA-256 is
`23240ef9f8b0a9a324110b1c2331de31dc1b0e08f5359cb707e51a939af56cd3`.

The seven focused CTest suites pass. The static inspector passes 11 fixture
tests. The package contains 23 DLLs and checks 30 required exports. Its ordinary
dependency closure has 3,645 bindings and zero issues. The installed utility's
closure has 18 modules, 3,239 bindings and zero issues.

The regression checks cover mixed FH3/FH4 cleanup, cross-DLL rethrow, thread
state, C SEH, termination, local token privilege state and empty claims.
Both Wasm NT compatibility suites pass after rebuilding their SDKs. Heap
exception tests retain the original allocation and check access from another
thread after failure. A 32 MiB family quota produces an explicit KernelBase
initialization error when NLS storage does not fit.

The final full Windows run passes 58 of 60 tests. Two separate standard-input
assertions remain unresolved: `tests/arguments.c`
expects an invalid inherited input handle on write, and `tests/guest.c` expects
it on read. Serial runs return 7 and 31. These direct ABI tests do not use the
native PE loader or the Wine DLL package.

Build and diagnostic iterations resolved SDK identity mismatches, generated
header placement, a Windows integer-pointer type mismatch, C++ fixture unwind
flags, patch hunk counts and debugger command syntax. The builds still emit
Wine unused-debug and declaration-order warnings, intentional adapter symbol
override warnings, and Rust linker-output warnings.
