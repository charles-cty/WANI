# Calls and events validation: 2026-12-08

The subsequent [broker process validation](validation-broker-processes-2026-12-08.md)
records the central process table, simultaneous workers, transport version 17
and the expanded 34-suite result. Counts below describe the earlier validation.

The [execution contract](calls-and-events.md) defines downcalls, runtime
upcalls, synchronous callbacks, and asynchronous console delivery. The Windows
source routes Ctrl+C and Ctrl+Break through per-session wait-only grants.
An independent dispatcher creates guest control threads with separate Stores,
stacks, TLS, TEBs, LastError locations, and execution state. Handler downcalls
can progress while the primary thread computes or waits for input.

The Windows Release build passed all 32 CTest suites in 39.11 seconds.
The subsequent one-unit fuel boundary check preserves one unit for the parent
when descendant reservations round down.
The console suite covers 29 cases across native Windows and both Wasm widths.
The later child-budget test passed all four parent/child width combinations,
including eleven creations per combination. Both WSL SDK archives rebuilt,
and all 37 requested symbols are defined in each archive. Symbol presence and
behavior support are recorded separately in the coverage table.

The ABI has 81 imports: 70 C++ bindings and eleven Rust bindings. Host
translation adds one extension. Transport version 16 has an 88-byte startup
record, a 28-byte child-create header and fixed-width inheritance records. The PE export catalog has
45 entries. The NT behavior count is 79 names, excluding NtCurrentTeb and the
unsupported NtDeviceIoControlFile entry.

## Checks

Windows builds and execution use Windows-local source and build directories.
The build wrapper discovers Visual Studio with vswhere, initializes MSVC, and
restores the working directory. WSL SDK builds use Linux tools and independent
output directories. Win32Wasmify changes live in the adjacent repository.

| Check | Result and evidence |
| --- | --- |
| Complete WANI suite | 32/32 passed; `out/completion/process-family-complete-tests.log` |
| Console and CRT delivery | Ctrl+C, Ctrl+Break, pure computation, blocked input, fresh thread IDs and TLS, LastError, reverse order, FALSE propagation, repeated delivery, ignore-state restoration, handler mutations, SIGINT/SIGBREAK and default exit |
| Event authority and lifetime | Two simultaneous subscriptions, events pending before transfer, repeat coalescing, wait-only grants, closed-session removal, and concurrent source/subscription destruction; `console_event_grants` |
| Control resource errors | Thread quota exhaustion and handler fuel exhaustion end the session; repeat shutdown calls complete safely; `out/completion/sdk-shutdown.log` |
| PE adapter | Both PE address widths on both Wasm widths; independent execution context, typed callback arguments, return and release, and registration rejection before executor installation |
| PE messages | PE32 and PE32+ machine va_list and argument arrays, reordered pointer/u32/u64 inserts, ANSI/Unicode strings, system inserts, image message tables, and guest allocation |
| Activation contexts | Native comparison plus both Wasm widths; external manifests, reference ownership, active stacks, sections, detailed queries, and missing keys. PE32/PE32+ resource manifests also pass on both Wasm widths |
| Debugger objects | Independent guest debugger and target threads, DebugBreak/RaiseException events, wrong-client rejection, continuation, and closure waking a pending wait; both SDK suites |
| Child processes | Four parent/child Wasm width combinations; fuel budgets 1, 2 and 3 at both widths; suspended startup, distinct IDs, resume counts, Unicode arguments/environment, working directory, file effects, completion code 259, handle-record reuse, and termination of a suspended child; `out/completion/child-budget.log` and `out/completion/fuel-boundaries.log` |
| File inheritance | Native Windows and all four parent/child Wasm width combinations, with all inheritable handles and selection lists. Shared positions, explicit offsets, duplicate identity, independent reopen, parent closure before resume, output redirection, inherited directory lookup, close protection, excluded handles and invalid lists pass; `out/completion/inheritance-protected.log` |
| Shared file authority | Two broker sessions concurrently read 4096 asymmetric words in structured random batches. Their combined reads contain each word exactly once. Tests also check write partitions, reduced grants, parent closure, cross-session lock release, rejected quota changes and startup-stream ID collisions; `file_authority` |
| Shared redirected input | Both Wasm widths pass parent read of three bytes, child read of two bytes and parent continuation at byte six. Stream and file-authority regressions also pass after sharing default stream objects; `out/completion/inherited-input-final.log` |
| Process-family mutants | All four Wasm parent/child width combinations; named contention, recursive counts, restricted access, explicit case-insensitive lookup, return and forced-termination abandonment, anonymous inheritance and parent-handle closure. Separate broker tests check root namespace isolation, equal thread IDs across processes, ownership after last-handle closure, quotas, stale IDs and malformed records; `out/completion/mutants-inherited.log` and `object_authority` |
| PE child processes | Both parent Wasm widths with both PE widths, first compilation and cached execution; suspended startup, resume, distinct process IDs, exit code 37 and exact bytes `13 80 41 00 ff`. Inherited standard output writes `ff 00 41 80 13` after the parent closes its handle before resume. Both widths also preserve output handles when no compiler is configured or the PE image is malformed. Evidence: `out/completion/inheritance-pe-children.log` |
| Native API boundaries | Time range, path classification, DOS names, module records, message resources/allocation, recursive heap locks, suspended starts, mutant abandonment and byte pipes |
| Pipe boundaries | Patterned 13,091-byte writes through 37-byte buffers, 211-byte reads, wraparound, reconnect/listen, exact capacity, oversized nonblocking writes, full-buffer writes and empty reads. Message tests compare native Windows and both Wasm widths: short reads, peek, byte/message transitions, zero-length messages, concurrent writer boundaries, interrupted writes and clean reconnect |
| Final pipe regressions | Native, wasm32 and wasm64 message tests and both SDK suites passed after the connection-generation fixes; `out/completion/pipe-generations-final.log` |
| WSL SDKs | Both archives rebuilt; symbol inspection confirms all 37 requested names in each width |
| Translator regression | 46 Cargo integration cases, including independent Sail C comparison, host compilation, cache reuse, malformed JSON/image frames and one FS/GS specialization at three thread bases per PE width; `out/completion/translator-complete-tests.log` |
| Native memory concurrency | Real guest Stores alternate complementary 16-, 32- and 64-bit patterns while another Store performs 150,000 reads. Asymmetric byte sequences also cross alignment and page boundaries; `out/completion/native-scalars-final-test.log` |
| Actual translated console execution | PE32 and PE32+ passed real host events during primary computation, two handler chains, separate machine state, direct TEB process-ID checks and orderly shutdown. With the process-family SDK, the complete PE32 runs took 3.80 and 0.64 seconds; PE32+ took 3.17 and 0.56 seconds. These durations include process startup and two event deliveries. Evidence: `out/completion/objects-pe-regressions.log` |
| Bounded console regressions | Both PE widths passed again with the one-minute session deadline; the complete console suite also passed; `out/completion/control-bounds-final.log` |
| Live-object quota | Closing the last handle to an owned mutant does not refund its live-object capacity. Ownership release or abandonment permits collection; `out/completion/object-live-quota.log` |
| Static checks | Git whitespace, Rust/Zig formatting, Bash syntax, Clippy, symbol/import/catalog counts, and the application-independence scan |

## Supported profiles

Child images are Wasm, PE32, or PE32+ files loaded under the parent's explicit mounts. Each
child runs in its own sandbox worker. Memory, handles, fuel and write authority are
reserved under the [family resource policy](broker-processes.md); fuel transfers
from the calling Store. Unused write capacity returns without increasing the
original budget. Siblings and nested descendants can run concurrently.
Parent shutdown cancels descendants. File, directory and stream
handles and mutants can be inherited, with explicit selection lists and standard bindings.
Section and debug object inheritance and additional
process attributes remain outside this process profile.

Debug objects attach to the current guest process and carry explicit exception
events. Cross-session attachment and translated machine-fault recovery require
further debugger integration. Activation contexts use Wine's manifest parser
with guest file reads and PE resource lookup.

Pipes use synchronous byte and message modes within one guest process.
Cross-session connections, overlapped I/O and direct nonblocking handoff to a
pending reader require separate implementation. Dynamic DLL loading uses the
PE engine; source-compiled SDK applications use static module records.

POSIX process/thread selection, signal masks, pending queues, nesting and
interrupted/restarted waits require their own delivery policy. Windows console
handling uses the control-thread rules in the execution contract.

The native x86 engine creates independent machines for console control threads.
It supports naturally aligned scalar communication through shared memory.
General x86 thread creation, locked instructions, SEH and floating-point callback
signatures remain outside the current translator profile. FS/GS bases remain
dynamic and new TEB addresses reuse existing instruction specializations.
Missing code still requires host compilation. Measured fixture durations do
not establish a response-time bound for arbitrary images. Matching compiler,
model and Zig versions are required.

## Resolved issues and instruction conflicts


The function table originally assigned index 1 to an ordinary function, which
collided with `SIG_IGN`. SDK linking now uses `--table-base=2`. A blocked-input
path recursively acquired its initialization mutex; separate initialization
and read locks remove that deadlock. Input reads now release the broker RPC
lock between polls.

LocalAlloc exposed missing heap user-value operations and a Wine-private heap
flag. WANI now owns the required metadata and flag constant. Explicit heap
locks use recursive ownership per heap, so allocation from another heap can
progress. UCRT message formatting required explicit `h`/`l` string modifiers.
Large output capacities now work, with allocation-size overflow checks.

Pipe connection states initially fell through the NT-to-Win32 conversion table
and produced error 317. The new mappings match Wine's error table. Native
comparison also established that a disconnected server must listen again, and
that an oversized nonblocking buffered write returns success with zero bytes.
Blocking writes now continue as readers free space. Temporary pipe diagnostics
were removed after that comparison.

One targeted build selected only `win32_guests`; the wasm64 test still linked
the old archive. Building `win64_guests` corrected the stale result. The
commands that exposed the build and comparison failures were:

```powershell
& .\build.ps1 -Targets @('win32_guests')
ctest.exe --test-dir build --output-on-failure -j 2 -R '^(guest_sdk|wasm64_guest_sdk)$'
& .\build.ps1 -Targets @('win32_guests', 'win64_guests', 'api-coverage-native')
ctest.exe --test-dir build --output-on-failure -j 3 -R '^(native_api_coverage|guest_sdk|wasm64_guest_sdk)$'
& .\build\api-coverage-native.exe
```

A native blocked-read assertion initially required LastError preservation
across ReadConsole itself. That assertion now applies to the pure-computation
case. A temporary Clang signal probe omitted `-DCOM_NO_WINDOWS_H` and failed on
`oleidl.h`; its flags were corrected to match the SDK build:

```powershell
& "$sdk\bin\clang.exe" @flags -c "$stage\guest\$unit.c" -o "$build\win32\$unit.o"
```

Rust formatting was applied after the first check. Patch applications with a
duplicate file target were rejected and reapplied as one operation per file.
The WSL PATH selected Swift's LLD 21, which rejected `--no-stack-first` in a
temporary verification link. Its default places the stack after data, so the
verification command omitted that flag. The Windows SDK link stays unchanged.
The original command was:

```sh
wasm-ld -m "wasm$width" --no-entry --export=wani_main --export-memory --export=__wasm_call_ctors --shared-memory --import-memory=wani_v6,memory --export-table --table-base=2 "--max-memory=$maximum_memory" --export-if-defined=wani_thread_start --export=__stack_pointer --export=__wasm_init_tls --export=__tls_size --export=__tls_align --global-base=65536 --no-stack-first -z stack-size=65536 "out/calls-events/$fixture$width.o" "$sdk_dir/lib/wani-win32.a" -o "out/calls-events/$fixture$width.wasm"
```

Optional reference searches used two absent paths; the supplied workspace
instructions and the actual Windows CLI path were used instead:

```sh
cat ../Win32Wasmify/AGENTS.md
rg -n 'arguments.*push|guest_arguments|program_name|filename\(' src/main.cpp src/broker/session.cpp
```

The prescribed CMake/Ninja build internally runs `cmd.exe /C`. This conflicts
with the blanket instruction against CMD. The Windows-local build procedure
was retained; no agent command directly invoked CMD. Rust reported existing
MSVC import-library linker-output warnings. No new dependency or network
workaround was required. No subagents were used. Source and artifact boundary
copies used UNC paths; native tools ran in Windows-local directories.

The completion pass resolved additional integration failures:

- PE message adapters now decode machine va_list instead of treating it as a
  Wasm va_list. External and resource manifests use guest-owned file buffers;
  wasm32 does not need native section mapping for manifest input.
- Wine-private activation entry signatures differ from native Windows. Native
  comparisons use public CreateActCtxW/ActivateActCtx and NT query/reference
  entries whose contracts match. A corrupt initial patch hunk, duplicate helper
  definitions, missing UTF-8/text helpers, and DWORD pointer-type mismatches
  were corrected during the build.
- The NT-to-Win32 status conversion uses Wine's complete generated error table.
  A false IsTextUnicode classification is a successful service result.
- Child responses initially failed the worker's empty-response rule. The
  worker now validates each fixed child response size. Finish also holds the
  request lock. Repeated child creation checks record reclamation. Unused
  write partitions return conservatively; the broker tracks a monotonic fuel
  allowance independently of worker requests.
- A control dispatcher trap initially left the primary thread running until
  timeout. Dispatcher failure now reports the trap and ends the worker.
- The translator allocated through CRT locks before CRT initialization. Guest
  initialization now precedes the first shared SDK allocation.
- New TEB addresses invalidate some AOT guards. Explicit callback discovery
  hints supply known entries, and the host compiler supplies guarded variants
  for the new execution context. Each Store binds its own code modules.
- Image resources now have registered guest module ranges. Process detach
  follows control-thread shutdown. Repeated shutdown returns safely.
- Native scalar memory access originally used byte loops. Aligned scalar
  loads/stores now use one operation. An independent concurrent Store test
  checks complementary patterns and alignment/page boundaries.
- The code-module source set initially omitted the shared allocator and its
  profile. Application, generated-module and test source sets now include the
  required files. Binary compiler errors use framed UTF-8 diagnostics, with
  boundary-safe truncation. Startup errors include captured stderr.
- Windows lacked z3.lib although libz3.dll was present. A temporary import
  library was derived from that DLL's exports. Default PATH selected an older
  LLD, and Zig 0.17.1 had changed build APIs. Validation uses the matching
  Windows Zig 0.16.0 application/compiler pair and package-local LLD 21 and
  Binaryen. The unavailable development Zig download returned HTTP 404.
- The translator reference test required a Sail C executable that was absent.
  Building the pinned C model supplied the independent reference. Its existing
  generated-source warnings were retained.
- Windows rejected relinking wani.exe while a console run still held the
  executable. Validation now waits for that run to end before relinking.

The commands that exposed additional shell, environment and fixture failures
include the following. Corrected commands use the documented working directory
and staged Windows-local tools.

```sh
for width in 32 64; do cp -- ../Win32Wasmify/runtime/{allocation,control,imports,launcher,loader,native_memory,startup,translation}.zig "../Win32Wasmify/build/control$width/" 2>/dev/null || true; done
cp -- ../Win32Wasmify/runtime/native_memory.zig ../Win32Wasmify/build/control32/memory.zig
cp -- ../Win32Wasmify/runtime/build-output.zig ../Win32Wasmify/build/control32/build.zig
zig build -Dwani-sdk=/home/ubuntu/WANI/out/completion/sdk64 -Dstrip=false -Doptimize=ReleaseFast
pwsh.exe -WorkingDirectory 'C:\My\Temp\wani-mounts' -File '.\run-native-controls.ps1'
head -40 out/completion/control64-windows-build.log
head -30 out/completion/control32-windows-build.log
tail -12 out/completion/compiler-exit.log
```

The first copy group ran from a generated build directory. The Zig command
first ran from the translator root, which does not accept generated-application
options. The relative log reads also used the translator directory instead of
WANI. PowerShell resolves the File argument before applying WorkingDirectory;
calling the staged script from Command fixed that invocation. One temporary
runner received an incorrect translator-root argument, and another was started
before its output artifact existed. They were rerun after correcting the path
and waiting for the build. Optional source probes also referenced absent
translation.cpp, host.rs, decode.rs, runtime/profile.zig, and Zig internal files;
the actual files and generated profiles supplied the needed context.

```powershell
cargo.exe build --locked --release -j 4
& 'E:\Programs\Zig\0.17.1\zig.exe' build -Dwani-sdk=C:\My\Temp\wani-mounts\build\win64\sdk -Dstrip=false -Doptimize=ReleaseFast
& .\build.ps1 -Targets @('wani')
```

No subagents, privilege escalation, new dependency, or proxy configuration was
used. Project code and documents contain no experiment-specific application
integration.

Early translated checks needed a longer cold-compilation deadline because each
new TEB required code variants. Staging now retains dynamic FS/GS bases and
guards only known vector elements. Both PE widths reuse their specializations
across control threads. The translated runner now has a one-minute session
deadline; ordinary console cases retain their ten-second deadline.

The final untracked-file whitespace probe initially treated required diff
context prefixes as trailing whitespace. Rechecking added lines separately
validated the patch without modifying its context. A stale command-session
poll also returned an unknown-session error; the completed log supplied the
result. These probe failures did not change project behavior.

The final fuel-boundary check covers budgets of one, two and three units at both
Wasm widths. The parent retains the rounding remainder, so a one-unit budget
reports fuel exhaustion through the engine instead of failing startup validation.
The broker's descendant reservation remains rounded down.

The completion pass resolved these additional issues:

- Disconnect could free a message descriptor while a blocked server writer
  still held its address. Each transfer now retains the connection generation.
  This also prevents byte transfers and pending listens from crossing a
  disconnect/reconnect boundary. Zero-length message writes initialize their
  completion status explicitly.
- Native Windows serializes a control request behind a synchronous write on
  the same server file object. The first comparison fixture blocked there.
  The native case now cancels a client write through the server; the Wasm case
  also checks direct cancellation of a server write. The owned blocked fixture
  was stopped before rebuilding. The original test command was
  `ctest.exe --test-dir build --output-on-failure -R '^pipe_messages$'`.
- Removing all segment-base knowledge suspended staging before instruction
  fetch. Suspending entire configuration vectors also retained too much model
  code. The implemented pass keeps discovery context and suspends specifically
  at thread-segment reads. Partial configuration values are never emitted as
  complete constants. An independent model comparison covers three asymmetric
  FS/GS base addresses at both widths.
- A PE child fixture's automatic array initializer required an unavailable
  `_memcpy` import. A static constant path removed that dependency. Both PE
  fixtures build with the existing freestanding flags.
- Image cache keys include explicit SDK, basename and image lengths before
  their contents. This keeps variable-size fields separate in the hash input.
- A generated application build found no `wasm-opt` on PATH. Explicit packaged
  linker and optimizer paths fixed the build. The original command was:

```powershell
& 'E:\Programs\Zig\zig-x86_64-windows-0.16.0\zig.exe' build -Dwani-sdk=C:\My\Temp\wani-mounts\build\win64\sdk -Dstrip=false -Doptimize=ReleaseFast
```

The broad formatting check found existing formatting differences in the Isla
dependency. The package-specific check passes without changing that dependency.
One formatting command ran from WANI instead of Win32Wasmify, and an optional
artifact lookup used `program.zig` instead of `main.zig`. Their original commands
were:

```sh
cargo fmt --all --check
cargo fmt -p win32wasmify --check
ls -lh ../Win32Wasmify/build/control32-dynamic/program.zig
```

Optional reference lookups also found absent sdk-integration, namedpipeapi.h,
ntifs.h and engine/config/src/lib.rs paths. The actual SDK, Wine headers and
engine configuration supplied the needed definitions. An unavailable
`tools.wait_agent` call returned a TypeError; ordinary command-session polling
was used instead. No agent was started. Duplicate-target and malformed-hunk
patch requests were rejected before changing files and were reapplied correctly.
The history reader accepts at most ten turns; a request for thirty was rejected
and repeated with ten. This read-only tool limit did not affect implementation.

The process-family pass resolved these additional issues:

- The first build selected `wani_files_tests`; the target is `wani_file_tests`.
  A new record typedef also collided with the existing `wani_inherited_handle`
  function. The record now uses `wani_inherited_record`.
- Moving positions into the broker initially advanced the position on an EOF
  read at an explicit offset. The native file regression established that EOF
  preserves position. Zero-byte transfers preserve it as well. Existing file
  tests and independent broker boundary checks pass after this correction.
- Directory lookup handles require the existing full sharing mode. The new
  inheritance fixture initially omitted delete sharing and received error 50.
  Its flags now match the supported directory-open contract.
- Native process startup can reuse a numeric handle which was excluded from
  inheritance. The native check now compares object identity. The guest check
  also requires the excluded handle ID to remain invalid. Both checks confirm
  that the file authority was excluded.
- Wine's Win32 mutant names are case-sensitive unless the NT caller sets
  `OBJ_CASE_INSENSITIVE`. The fixture now checks same-case Win32 opens and a
  separate case-insensitive NT open. The initial test expected uppercase
  Win32 names to resolve to the lowercase object.
- C++17 rejected `std::erase_if` and `unordered_map::contains`. The object
  service now uses the project's existing C++17 algorithms and map lookup.
- Default stream IDs can collide with preserved parent file IDs when the
  two sessions have different stream grants. Child startup streams now receive
  fresh IDs before inheritance. A broker test covers this collision directly.
  Last-error diagnostics also now inherit the selected standard error stream.
- Default redirected input initially created a separate broker position in
  each session. Child startup now shares the parent's granted stream object.
  The counted parent/child input sequence detects independent positions.
- A closed owned mutant still consumes live-object capacity. Counting owned
  objects without handles closes a quota bypass while retaining NT ownership
  and abandonment semantics.

The commands which exposed these build and test failures were:

```powershell
& .\build.ps1 -Targets @('wani', 'wani-worker', 'wani-worker32', 'wani_files_tests')
& .\build.ps1 -Targets @('wani', 'win32_guests', 'win64_guests')
ctest.exe --test-dir build --output-on-failure -j 3 -R '^(files|process_inheritance|process_creation|win32_application|guest_sdk|wasm64_guest_sdk)$'
ctest.exe --test-dir build --output-on-failure -R '^process_inheritance$'
ctest.exe --test-dir build --output-on-failure -R '^process_mutants$'
```

```sh
scripts/build-sdk.sh 64 out/completion/sdk64
rg -n 'NtQueryInformationProcess.*HandleCount|ObjectCount' tests/api-coverage.c tests/sdk-process.c
```

The optional source lookup referenced absent `tests/sdk-process.c`; the process
and SDK fixtures supplied the relevant checks. Native test stderr is explicit
so child failure codes remain visible when stdout is redirected. Rejected
patch hunks changed no files and were reapplied with the actual context.

The last process-family regression also rebuilt the embedded compiler SDK and
relinked real PE applications. All eight PE child executions, four child error
cases and four actual console runs passed in
`out/completion/objects-pe-regressions.log`. The independently rebuilt WSL
archives define all 37 requested symbols at both widths. The translator's
46 integration cases passed again in `out/completion/translator-objects-tests.log`.
