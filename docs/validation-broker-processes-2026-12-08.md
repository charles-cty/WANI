# Broker process validation: 2026-12-08

The [process contract](broker-processes.md) specifies one broker for a guest
process family and one sandbox worker, RPC connection and service thread per
guest process. The implementation replaces the per-parent active-child slot
with a central process table. Siblings and nested descendants can execute
concurrently, including mixed Wasm address widths.

## Implementation

`Processes` owns guest IDs, parent relationships, control grants, phases,
resource reservations, compiler admission and completion records. IDs are
monotonic within a family. Native worker PIDs remain internal. Startup transport
version 17 carries the guest process ID in the existing 88-byte record.

Cancellation is sticky and propagates through a subtree. It reaches suspended
startup, queued compilation, active compilation and blocked synchronous I/O.
Worker I/O cancellation targets the broker service thread that runs that worker.
Completion waits for descendant cleanup before returning memory, handle and
worker capacity. Closing a control grant preserves execution.

The CLI exposes live worker and aggregate native memory limits, plus a final
JSON process report. The report bounds retained history and includes outer Job
accounting. Native workers, translation services and compilation helpers join
the family Job in addition to their individual sandbox Jobs.

## Checks

Windows sources and build output are staged on a Windows filesystem. The build
wrapper discovers Visual Studio with `vswhere.exe`, initializes the developer
shell and restores the Windows working directory. WSL builds and checks use
Linux tools. No subagents or new dependencies were used.

| Check | Evidence |
| --- | --- |
| Complete WANI regression | 34/34 passed in 45.72 seconds; `out/multiworker/complete-all-tests.log`. The expanded multiple-worker suite passed in 25.75 seconds |
| Concurrent siblings | Three suspended siblings must all publish ready markers before the root releases their gate. They share an inherited file and named mutant. The final counter must equal `31 * (13 + 37 + 81)` |
| Trap isolation | A fourth sibling traps while the three counter workers remain active; they then complete with their distinct exit codes |
| Nested cancellation | A branch starts a grandchild. Terminating the branch completes its subtree while siblings remain usable |
| Root exit | A root exits with a live branch, grandchild and sibling. Final process-table and native Job counts require no surviving workers |
| Admission and rollback | A two-worker family rejects a second live child without changing caller outputs. Twelve missing-image failures alternate with successful creations |
| Handle closure | A child passes a file barrier after the parent closes both control handles |
| Compiler cancellation | A native failure-injection translator stalls after reading a request and records its PID. A sibling completes before cancellation. Subtree termination must finish within three seconds and permit another sibling; final native Job membership must be empty |
| Registry boundaries | Repeated rollback preserves parent fuel and write allowances. IDs are not reused. Ancestors cannot use ungranted descendant handles. Resume cannot restart a cancelled process |
| Suspended deadline | Setting the cancellation token without a process-control request must complete a suspended process without running its entry |
| Compiler admission | Cancelling a queued third compilation releases the wait without consuming either of the two active leases |
| Blocked output | The launcher leaves stdout unread. One child blocks in a native pipe write, and another waits for the same open object. The root terminates that waiter, completes a healthy sibling and then terminates the writer |
| Native accounting | Outer Job active-process count is zero on completion; peak committed memory stays within its limit. Total native processes include every worker |
| Translator regression | All 46 cases passed; `out/multiworker/translator-tests.log` |
| Real PE execution | Eight child executions across both parent and PE widths, four rejected-create cases and four real console-event runs passed on the final build; `out/multiworker/final-pe-regression.log` |
| Static checks | WANI and Win32Wasmify whitespace checks, package-specific Rust formatting, SDK build-script syntax and application-independence scan passed |

`multiple_workers` runs both root Wasm widths and both child widths. Its root,
exit, quota, blocked-output and compiler-cancellation modes test ten execution
configurations. The compiler fixture
is an intentional failure-injection executable and is part of the integration
test. Test directories and fixtures are removed after execution.

The [earlier calls and events report](validation-calls-events-2026-12-08.md)
records the SDK, API, console and translator behavior checks. Object-service
coverage remains explicit: cross-process pipe connections, debugger attachment,
section inheritance and POSIX signal policy retain their documented limits.

## Resolved issues and instruction conflicts

- The first registry test expected a reclaimed allocation to produce an equal
  or larger next allocation. Admission takes half the remaining capacity, so
  that expectation was incorrect. The test now checks repeated reclamation,
  worker capacity and exact parent fuel/write refunds.
- The full regression exposed a blocked-output cancellation failure. A worker
  was constructed on the parent thread and served on another thread, so
  `CancelSynchronousIo` targeted the wrong thread. The service thread now binds
  its deadline watcher before startup while preserving the original deadline.
  The stream and multiple-worker suites then passed together.
- Review found that a suspended service could wait after its native deadline
  set the cancellation token. Startup now checks the token during its bounded
  wait. A direct cancellation test covers the path without resume or terminate.
- File inheritance had retained a family-wide mutex across native I/O. File
  sessions now have separate grant locks and cancellation-aware open-object
  locks. A blocked stream no longer stops unrelated sibling file operations.
  Two-object copies acquire their open locks in a stable order.
- The blocked-output test also exposed startup stream queries waiting behind
  an output operation. The broker retains the fixed native stream types, and
  guest object-kind queries use those facts without taking the write lock.
  The two blocked-output configurations then passed, including cancellation
  of a child waiting for the same open object.
- A new 64 KiB constant output buffer increased shared-memory startup fuel and
  exhausted a late child's deliberately shrinking fuel transfer. A 4 KiB
  buffer still fills the unread pipe and keeps the fixture's startup cost small.
  The extra handle-closure creation also reduced the final transfer. The fixture
  now starts with enough fuel for all eighteen successive transfers and CRT
  startup, while retaining the production fuel policy.
- A numeric PID lookup reported a process after its family Job was already
  empty. Windows can reuse a completed worker's PID, and a process object can
  outlive execution. The integration check now uses the owned Job's active
  process count, which identifies the family without a PID lookup race.
- Several patch requests had stale context or duplicate target entries. They
  were rejected before changing files and reapplied with the correct context.
- Optional source reads ran from Win32Wasmify with WANI-relative paths. Reads
  from WANI supplied the files. A process probe returned status one for absent
  optional process names; a structured process inventory supplied the facts.
  The Wine file implementation is in `dlls/msvcrt/file.c`; an optional lookup
  first used the absent `dlls/ucrtbase/file.c` path.
- Existing upstream Rust and MSVC library warnings remain. CMake invokes CMD
  internally on Windows. Native builds retain that generator behavior under
  the prescribed Windows workflow; no command directly invokes CMD.
- The PowerShell skill permits UNC script execution in some cases. The user's
  stricter workspace rule applies here: UNC paths are used only for boundary
  copies, and native builds and tests use staged Windows-local files.

The commands that exposed the test and probe failures were:

```powershell
ctest.exe --test-dir build --output-on-failure -j 3
ctest.exe --test-dir build --output-on-failure -R "^multiple_workers$"
ctest.exe --test-dir build --output-on-failure -R "^(multiple_workers|streams)$"
Get-Process wani, wani-worker, wani-worker32, wani-aot, win32wasmify, zig, wasm-ld, wasm-opt -ErrorAction SilentlyContinue | ForEach-Object { "PROCESS`t$($_.Id)`t$($_.ProcessName)`t$($_.CPU)`t$($_.StartTime.ToString("o"))" }
```

```sh
rg -n 'stdio|output|write_budget|remaining_write' src/broker/files.{cpp,hpp}
sed -n '1,200p' tests/pe-child-parent.c
rg -n 'GetConsoleMode|GetFileType|NtQuery' third_party/wine/dlls/ucrtbase/file.c guest/crt.c
```

Commit preparation found extra blank lines at EOF in four SDK source files.
These were removed in a separate style commit. The first command group did
not stop after `git diff --cached --check` failed; later groups use `set -e`.
The Wine patch's space-only context lines are required unified-diff syntax.
Source whitespace checks exclude patch files; patch additions and syntax are
checked separately. An optional `cat .gitattributes` probe found no file, and
no attributes file was added. The translator validation count was corrected
from 45 to the 46 cases in the completed test log. Runtime behavior is unchanged
by these commit-preparation changes.
