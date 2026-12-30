# Wine patch maintenance

Build scripts export the pinned Wine revision and apply these patches in filename
order. Patch only the build-tree copies. Keep platform policy in `guest` and
use Wine changes for algorithm corrections or explicit architecture boundaries.

## Patch categories

Use `WANI_GUEST` for process, thread, console, TEB and CRT policy across
Wasm and native x64 backends (0011, 0016, 0017, 0024 and 0025). Use `__wasm__` for CPU context,
varargs, floating state and PE argument adapters (0001, 0012 and 0020 to
0022). Keep target-independent declarations and algorithm fixes such as
0006 and 0014 independent of both macros.

## C runtime boundary

`0026-wasm-memory-probes.patch` uses checked NT memory copies for string and
fixed local-memory probes on Wasm. Native builds keep Wine's SEH probes.

PE termination exports use explicit engine contracts for guest handler
addresses. Discovery keeps decorated MSVCRT names and permits an explicitly
declared calling convention for a Wine stub implemented by the engine.

`0019-crt-state-domains.patch` selects lazy CRT thread data and allocation
mode by the active execution domain. WANI owns domain selection and storage;
Wine retains its thread-data initialization and locale algorithms. Locale
globals use domain-specific storage. Thread cleanup releases each domain's
thread data. Thread data uses PE32-addressable VM storage so field pointers
also fit PE32 callers of a wasm64 SDK. Application type and exit queues retain
shared ownership.

`0020-crt-guest-floating-state.patch` routes Wasm control/status operations
through the thread-owned raw x87/MXCSR record. Runtime PE width selects x87/SSE
behavior independently of SDK pointer width. The hooks retain Windows control
encodings and invalid-parameter output ordering. Arithmetic capabilities remain
part of the execution engine's contract. Native x64 hooks read and update
hardware MXCSR; Wasm hooks retain their emulated floating state.

`0021-crt-windows-printf-arguments.patch` retains Wine's format parser and output
algorithms while accepting checked Windows argument readers. Guest pointer
width selects native integer and pointer rendering. Count writes use checked
guest memory, while C callers retain their own va_list callback. The patch also
handles char integer modifiers, bounds numeric field parsing, and stops output
after a guest read fails. Stream identity and adapter resource limits belong to
`guest/crt-format.c`; the SDK discovers explicit common formatter adapters.
Standard stream records and dynamic stream blocks use the existing ADDRESS32
VM allocator. Their addresses can cross the PE32 boundary as opaque identities.
The `__iob_func` array keeps its PE32 restriction because its element stride
still follows the SDK's internal FILE layout.

`0022-crt-windows-scan-arguments.patch` routes argument reads and result stores
through the checked PE context for common string scans. Native C scanf calls
retain their own argument handling. Guest width controls pointer-sized numeric
fields. UCRT wide-specifier options and Windows long-double/count widths are
explicit. Secure string capacity checks run before writing the reserved
terminator slot. Character conversion and rounding limits are enforced at the
conversion that requires them.

`0011-crt-platform-hooks.patch` changes three CRT files at six function boundaries:

- `main.c` skips native CPU exception initialization. The build renames `DllMain`
  for that translation unit with `-DDllMain=wani_crt_dll_main`.
- `thread.c` delegates `_beginthread` and `_beginthreadex` to `guest/crt-thread.c`.
  `_endthreadex` uses the SDK's `ExitThread`. Wine still owns lazy thread data,
  `_endthread` handle closure, heap allocation, locks and thread-data cleanup.
- `exit.c` delegates normal termination and error reporting to `guest/crt.c`.
  Wine still owns onexit registration and execution. The WANI exit hook calls
  `_cexit`, flushes streams and calls the SDK's `ExitProcess`.

The hooks return or terminate before the native body. This keeps native Wine
code intact and avoids edits around each module-reference or GUI operation.
The build force-includes `guest/crt-platform.h` to declare these hooks and to
provide Wine's internal `FILE` definition before its public stdio headers.

`0025-crt-native-atexit.patch` keeps the PE import-library exit table out of
guest builds and disables Wine handler4 initialization where WANI owns the
exception boundary. Shared Wine exit queues retain the process callbacks;
native C SEH uses the WANI register-context adapter. C++ unwinding remains
unsupported.

`0012-crt-wasm-varargs.patch` is independent of WANI services. It changes only
the CRT internal header, wide formatting implementation and shared printf/scanf
templates. Its long-double type discriminator is declared in `msvcrt.h`.
It consumes the compiler's argument layout and retains Wine conversion precision.

The following upstream files remain unchanged by the CRT port:

- `include/wine/debug.h`: `guest/wine-debug.h` selects the WANI build's logging
  policy after including the upstream header.
- `dlls/msvcrt/data.c`: SDK `GetVersion`, `GetVersionExA` and `GetVersionExW`
  provide the host version snapshot through `guest/version.c`.
- `dlls/msvcrt/except.c`: native SEH and C++ unwinding are excluded at the source
  manifest boundary. Explicit C signals use the small Wine-derived
  `guest/crt-signals.c` adapter, which also supplies per-thread exception state
  and termination handlers. Native C SEH uses `guest/native-exceptions.c` and
  the Windows execution adapter. There are no conditional ranges hiding arbitrary
  additions to the upstream exception file.

Keep these ownership boundaries explicit. Do not reduce patch counts by copying
whole Wine files or extracting source fragments during the build.

## Update procedure

1. Review upstream changes in the patched files and the CRT source list, including
   `except.c` and its signal code. Compare the signal adapter when that code changes.
2. Export the new revision into a fresh build directory and apply the full patch
   series. Resolve each hunk against the new implementation. Remove patches when
   upstream provides the required behavior.
3. Build wasm32, wasm64 and native x64 SDKs with the Windows and Linux/WSL paths. Check that logging,
   version data, signal state and thread policy remain in the WANI adapters.
4. Run `c_runtime`, `native_crt`, `native_pe`, both Wasm SDK suites and the
   full Windows CTest suite. The CRT
   fixture checks constructors, thread handle ownership, errno, explicit signals,
   signal context restoration, exit callbacks, flush behavior and `%L` varargs.

The build can validate only the pinned revision. Applying cleanly to a later Wine
revision does not establish semantic compatibility with that revision.

## Path combinations

The SDK compiles the complete pinned `dlls/kernelbase/path.c` translation unit.
Its `PathFindFileNameW` replaces the former guest subset. Public path declarations
come from `shlwapi.h` and `pathcch.h`; SDK discovery retains only exports whose
transitive dependencies link. The SDK provides the static `shlwapi.dll` module
identity. PathCch API sets use their existing kernelbase host.

`0014-path-combine-canonicalization.patch` corrects `PathCombineW` at two
boundaries: a rooted file cannot obtain a root from a relative directory, and
the combined temporary path uses bounded PathCch canonicalization. The separate
`PathCanonicalizeW` entry retains the pinned implementation.

The application integration test compares return values and UTF-16 output for
88 directory/file combinations with native Windows. It also checks overlapping
buffers, repeated separators and both sides of the MAX_PATH output boundary.
The PE SDK tests check the shell/kernelbase export identity, pointer results and
dynamic module lookup at both guest widths. These cases cover ordinary path
combinations; the pinned algorithms still differ from Windows for some oversized
single components and other path helpers.

## Console input declaration

`0015-console-wide-declaration.patch` adds the public `_getwch` declaration to
the pinned CRT header. Its implementation remains Wine-owned. The SDK supplies
console mode changes and ANSI/UTF-16 input records through the existing broker
terminal service and cancellable input thread.
`0016-crt-console-handles.patch` obtains private copies of granted standard
console handles through `guest/crt.c`. It retains Wine's lazy handle caching,
console lock, character selection and input mode restoration. The guest path
namespace does not expose console device paths.

## CRT invalid parameters

`0017-crt-invalid-parameter.patch` routes implicit CRT parameter failures through
the calling PE executor when it has selected a `wani_pe_context`. The executor
owns PE handler addresses and calling conventions. The SDK records callback
failure status in the borrowed context. Nested SDK calls select their own
context and restore the previous one before returning. Outside a selected PE
context, Wine retains handler ownership and its existing failure behavior.
The patch also declares the two noinfo entry points in the public CRT header.
The pinned Wine `_read` path returns EBADF without invoking a handler. In a
selected PE context, the patch invokes the guest handler for an invalid file
descriptor, including zero-length reads, with EBADF set before the callback.
It releases the descriptor lock before calling guest code.
SDK calls outside that context retain the pinned Wine behavior.

`0018-crt-purecall-declaration.patch` exposes `_purecall` in the public header
and aligns the internal declaration and definition with its integer return
type. PE calls use the execution engine's handler registration and callback
execution. The static SDK retains Wine's handler and termination behavior.

`0023-crt-commit-mode-declaration.patch` exposes Wine's existing `__p__commode`
accessor. Public and private UCRT names retain the same process state, as on
native Windows. The discovery catalog supplies the existing export aliases.

`0024-crt-pe-math-error.patch` sends Wine math errors to the selected PE
executor. It gives the executor the SDK record for the duration of the call.
Wine applies its errno rules if the guest handler declines the error. Outside
a PE context Wine uses its own registered callback.

## Native PE package

`0008-msvcrt-handler4.patch` adds the modern MSVCRT FH4 export, its implementation,
thread exception accessors and FLS initialization and cleanup. It retains
MSVCRT's version mode and state. `0009-local-identity.patch` connects native
computer and user names to the guest identity and returns explicit unsupported
status for unavailable LSA authentication services. `0010-native-module-boundaries.patch`
adds explicit domain-claim limits and lets Winsock load without a Unix backend;
socket startup and Unix provider operations report unavailable services.
`0011-exception-callback-view.patch` enters the guest TEB for CRT language
handler callbacks from the Windows dispatcher. `0012-user32-data-only-init.patch`
keeps resource and string operations available without GUI process startup.
GUI calls retain their explicit unsupported boundary.
`0013-ntdll-version-state.patch` initializes internal Wine version queries
from the shared guest version contract. `0014-mixed-cxx-unwind.patch` runs
cleanup for frames crossed by the other C++ metadata format's unwind record.
`0015-privilege-display-names.patch` implements the ANSI and Unicode local
privilege-description queries, including short-buffer results and English
language identifiers.

`0016-local-lsa-policy.patch` supports local LSA connection lifetime and the
empty-domain Kerberos extended-policy query. It aligns the Kerberos message
numbers with the Windows SDK. Authentication, tickets and remote domains remain
unsupported.

`0017-nls-initialization-failure.patch` checks locale, sort and normalization
mapping failures and sort-cache allocation. A failed NLS dependency stops
KernelBase process initialization instead of using an unset table pointer.

The static SDK patch series applies to the shared adapter tree. Complete
native DLLs use a separate source export. The native package applies
the patches in `native/` there. Wine owns each module's source
plan and export table. WANI NT definitions replace the platform boundary at
link time; NT calls without an adapter return STATUS_NOT_IMPLEMENTED.
Win32u calls raise STATUS_NOT_IMPLEMENTED. Console events use Wine's handler
state and the WANI event source. Callback dispatch uses a snapshot so handlers
can change the list during an event.
The native CRT `_exit` path terminates through NT and discards buffered output.
Normal exit retains DLL detach notifications.
Native CRT console events dispatch both SIGINT and SIGBREAK. Kernelbase also
initializes the NT process creation record before passing it to the adapter.
`native/0006-drive-device-types.patch` routes `GetDriveTypeW` through the shared
guest entry. The broker supplies the Windows drive type for the backing volume
alongside its raw NT device information. Wine and the static SDK use this host
result without separate classification rules.
`native/0007-console-titles.patch` sends ANSI and UTF-16 current and original
title queries and title changes to the common guest entry. The broker calls
Windows console APIs. Both ConDrv protocols use the same service and validate
the guest console handle's access rights.
