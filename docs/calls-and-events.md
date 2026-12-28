# Calls, callbacks, and asynchronous events

WANI uses three execution boundaries. A downcall enters the runtime through a
`wani_v6` import. An upcall enters a declared guest execution entry from the
runtime. A guest callback transfers control from guest SDK code to application
code. These terms describe control flow, not API names or IPC directions.

The broker owns session authority. The worker owns guest execution. Guest SDK
code owns Win32 and CRT state. Console event grants identify the event type;
they carry no guest handler address. The worker receives wait-only authority
for the broker's Ctrl+C and Ctrl+Break synchronization objects.

## Execution rules

Synchronous callbacks use the calling thread, keep their arguments live until
return, and permit nested SDK calls. `wani_pe_context` implements this contract
for PE progress callbacks and implicit CRT invalid-parameter checks. Its borrowed
context must stay within the call. The PE executor selects the context on the
calling SDK thread and restores the previous context after nested calls. The
SDK records a failed upcall in `callback_status`; the executor checks this field
before using the SDK result. The context has synchronous call lifetime.

Asynchronous console events run on a guest control thread. That thread has its
own Store, stack, TLS, TEB, LastError, and execution state, and shares application
memory. The runtime must not concurrently enter a Store. A PE control thread
also needs independent machine state and code bindings in its own Store.

Event reception must progress while the application computes or blocks in I/O.
It must not acquire the ordinary broker request lock. Handler downcalls also
need a progress path. Events received during startup wait for guest readiness.
Shutdown closes event reception and wakes waiting dispatchers before joining
threads. Each event type has one pending latch. Repeated events of the same
type can coalesce while that latch is pending. A dispatcher serializes handler
chains and creates a fresh guest thread for each consumed event. Resource
exhaustion terminates the session with an error. Event acceptance and handler
completion are separate states.

Control threads use the session's memory, thread, and execution limits. The
runtime must reserve execution capacity for event handling without increasing
the session budget or repeatedly halving the application thread's fuel.
The implementation reserves one sixteenth of initial fuel once. Unused handler
fuel returns to the dispatcher after each handler thread finishes.

## Console and CRT policy

The host records a console event and wakes a forwarding mechanism. The broker
routes it to the associated live session. The worker schedules guest execution.
The SDK dispatches handlers in reverse registration order and stops when a
handler returns TRUE. NULL registration controls the Ctrl+C ignore state.
Registration, removal, handler reentrancy, and process exit require defined
synchronization. Unhandled Ctrl+C follows the console default exit policy.
Dispatch snapshots the handler list under its lock and invokes the snapshot
after releasing that lock. Registration changes affect later snapshots.
The Windows source broadcasts events to its active sessions, each of which
owns distinct event grants. Closing a session removes its subscription before
releasing the grants.

The CRT registers its own console handler and converts handled Ctrl+C into
SIGINT. Explicit `raise` retains its own behavior. Its reset and default-exit
rules must not be substituted for console signal delivery. Signal disposition
access must be synchronized once handlers can run concurrently.

The PE control executor also receives CRT console signals on its fresh guest
control thread. Its signal entry selects and invokes the process registration
with guest cdecl. The signal callback returns a handled flag; default handling
remains available when no handler is registered. SIGSEGV, SIGILL and SIGFPE
registration is per thread; ordinary signals share process registration.
CRT SEH filters select by the supplied exception code, temporarily bind the
thread's exception-pointer slot and restore it after a nested callback. The
engine owns PE-width exception-pointer storage separately from SDK pointers.
FPE callbacks also bind their subtype in thread-local CRT storage and restore
the previous code on return.

Application cancellation remains application policy. A long computation must
be interruptible without issuing another Win32 or WANI call. After a handled
event, the application must be able to continue normal execution.

POSIX signals require a separate policy for process- and thread-directed events,
masks, pending signals, nesting, and interrupted/restarted waits. They may reuse
the event and execution mechanisms after those rules are specified.

## Coverage and implementation order

Record Wasm memory width separately from PE address width. Both PE32 and PE32+
native-address engines currently use the wasm64 SDK. For each API, record SDK
linkage, PE adaptation, supported parameter modes, dependencies, and tests.
An exported name does not establish behavior support.

| Family | Current implementation and limits |
| --- | --- |
| Mapping | CreateFileMappingA converts the name and uses the W implementation. Named page-backed sections share a family namespace. |
| Messages | FormatMessageA/W format guest strings, Windows system messages, and PE message tables. Allocation uses guest LocalAlloc. PE adapters decode machine va_list and argument arrays with PE32 or PE32+ slot widths. |
| Modules | GetModuleHandleW, GetProcAddress, LoadLibraryA, and FreeLibrary operate on static SDK module records. Loading arbitrary DLL files needs a PE execution engine. PE catalog entries for module loading remain engine-local. |
| Diagnostics | OutputDebugStringA/W use the diagnostic text service and preserve LastError. DebugBreak and RaiseException deliver guest debug events and wait for continuation. An unhandled exception ends execution. |
| Terminals | SetConsoleTextAttribute uses the broker terminal service. SetConsoleCtrlHandler has reverse-order dispatch, removal, NULL ignore state, and independent guest control threads. |
| Paths | RtlDetermineDosPathNameType_U, RtlDoesFileExists_U, RtlDosSearchPath_U, RtlGetExePath, RtlGetSearchPath, RtlReleasePath, and RtlIsNameLegalDOS8Dot3 use guest paths and text services. Search paths use the application directory, current directory when permitted, and guest PATH; system-directory search awaits a guest system-module namespace. |
| Process parameters | RtlCreateProcessParametersEx, RtlDestroyProcessParameters, and RtlNormalizeProcessParams use guest-owned storage and pointer normalization. |
| Time | RtlTimeToSecondsSince1970 checks the unsigned 32-bit result range. |
| Heaps | RtlCompactHeap coalesces free blocks and reports the largest block. RtlLockHeap and RtlUnlockHeap retain recursive per-heap ownership; other heaps can make progress. Heap user information supports fixed LocalAlloc blocks. |
| Activation contexts | Wine parses external and PE resource manifests through guest file and image services. Contexts support thread activation stacks, reference ownership, section lookup, and information queries. |
| Debug objects | DbgUiConnectToDbg creates a guest debug object in the calling TEB. Guest debugger threads attach to the current guest process, wait for explicit exception events, continue them, detach, and close. Closing wakes pending waits and events. |
| Mutexes | NtCreateMutant, NtOpenMutant, NtReleaseMutant, and NtQueryMutant use host mutants granted by the broker within a process family. Names, recursion, waits, timeouts, inheritance and abandonment on thread or process exit are supported. Independent root sessions have separate namespaces. |
| Events | Named and unnamed manual-reset and auto-reset events support query, set, reset, duplicate, inheritance and single waits. WaitAny and atomic WaitAll support events, semaphores, timers and mutants in one process family. Mixed waits include threads and child processes. Alertable waits dispatch guest APCs. |
| Completion | [Completion ports, wait packets and worker factories](nt-coverage.md#synchronization-and-completion) support manual posts, automatic I/O posts and one-shot object waits. Thread pool work, wait, I/O and timer registrations serialize callbacks per registration. |
| Pipes | NtCreateNamedPipeFile supports synchronous and overlapped byte and message pipes across workers in one process family, bounded buffers, inherited endpoints, client connection, listen/disconnect/peek, information queries, read/write, and close. Message reads preserve boundaries and report partial messages; byte reads can cross message boundaries. Asynchronous reads and writes support events, IOCP and APC completion. |
| ALPC | [Family ports](nt-coverage.md#family-alpc-ports) support connection requests, acceptance, datagrams, synchronous requests, replies and disconnects. The protocol uses inline data only. |
| Process/thread lifecycle | A broker process manager owns simultaneous siblings and nested workers, family admission, guest identities, suspended startup, completion and subtree cancellation. NtCreateUserProcess loads Wasm, PE32 or PE32+ images under the parent's mounts. CreateProcessA/W use that service with command, environment, working directory and inherited standard handles. Compiler tasks share admission and cancellation. File, directory, stream, mutant, event, semaphore and pipe inheritance supports selection lists and standard bindings. Section and debug object inheritance requires additional object services. See the process-family contract. |
| Wine internals | is_console_handle uses guest terminal facts and preserves LastError. is_wow64 is FALSE for the Wasm guest architecture. |

Implement local RTL and wrapper functions first. Add independent event delivery
and validate Wasm control threads next. Extend the PE execution contract and
validate both PE widths. Track mutexes, pipes, child processes, activation
contexts, and debugger support as complete functional families.

## Acceptance checks

Image compilation receives counted PE bytes that the broker has read through
the guest mount authority. The compiler receives the image basename, model,
matching SDK archive and explicit tool paths. It returns Wasm bytes; the broker
then compiles those bytes for an independent child worker. Cache publication is
atomic. Child startup, suspension, authority and resource accounting use the
same contract for Wasm and translated PE images.

Thread-dependent FS/GS base values must stay dynamic in generated code. Code
discovery can use the configured code segment, while model calls that read a
thread segment remain residual operations. Guards retain the other segment and
MSR values. One specialization must execute correctly with different thread
base addresses, at both PE widths.

Inherited file handles retain their guest handle values and refer to the same
broker-owned open file object. Sequential transfers and explicit synchronous
offsets update one shared position. Reopening creates a new position. The
broker copies only selected grants and keeps close lifetime independent in
each process. Child memory contains fixed-width handle facts and owned names;
it contains no host handles or parent pointers. Parent and child consume their
own write partitions. A handle list restricts inheritance to its entries, and
each selected guest handle must have its inheritance flag set. Startup standard
handle bindings select inherited handles explicitly.

Mutant ownership is the pair of broker session process ID and guest thread ID.
Two sessions with the same thread number cannot release or recursively acquire
each other's ownership. A held mutant remains live after its last handle closes
and consumes live-object capacity until release or abandonment. The broker
abandons ownership when a session ends, including forced worker termination.

Completion work must exercise the image loader, guest object lifetimes, and
translated machine execution. PE message arguments use their machine ABI;
they must not be read as a Wasm va_list. Activation contexts own parsed manifest
data and use guest paths for external resources. Debug objects carry guest
events and continuation state. Child processes receive explicit session grants
and consume the parent's resource budget. Translated control threads own their
machine, stack, TEB, TLS, and per-Store code bindings until thread exit.

Check buffer sizes on both sides of each boundary, ANSI and Unicode names,
1970 and maximum-second time boundaries, normalized and relative process
parameters, recursive heap locking, and namespace-restricted searches.

Console integration checks cover Ctrl+C and Ctrl+Break, a pure computation loop, blocked input,
independent thread identity and TLS, reverse handler order, FALSE propagation,
NULL registration, registration changes during dispatch, repeated events,
startup and shutdown races, default exit, and resource exhaustion. Compare with
native Windows where behavior is shared. Exercise the actual host event source
as well as deterministic session event injection. Validate computation
interruption and subsequent application execution. Repeat applicable checks for
wasm32, wasm64, PE32, and PE32+; do not infer one from another. The PE adapter
integration tests exercise both address widths with a supplied executor. Actual
translated x86 event execution also requires the translator's thread executor;
that is a separate acceptance check.
