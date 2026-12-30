# Guest C runtime

The Wasm SDK builds Wine's CRT C implementation as a static library.
Native x64 uses complete Wine PE CRT DLLs. Both paths use WANI NT services.
`sdk/crt-sources.txt` selects the C translation units from the pinned Wine checkout. The build also compiles Wine's
musl math dependencies and NT bitmap operations. It applies source patches to
build-tree copies; the Wine submodule remains unchanged.

The Wasm SDKs use Wine CRT headers. Their final link uses `wani-win32.a`.
Zig builds `wani-compiler-rt.a`, including wide integer arithmetic helpers needed
by the allocator. Its members are also included in `wani-win32.a`, so existing
SDK consumers retain a single-library link. The application compiler
uses a WASI target to give both Clang and Zig the same standard-main symbol
convention, with `-nostdlibinc` and the Wine headers. The linker is invoked
directly and does not link WASI libc or its system calls.
Manual links export `__wasm_call_ctors`; SDK initialization calls it after CRT
attachment. `compile-win32.ps1` sets this option.

The native package uses Wine's complete CRT module builds and real PE export
tables. UCRT, MSVCRT and VCRuntime remain separate DLLs. WANI's NT adapter has
private bootstrap CRT state. Wine's `.spec` files and linker own the module
interfaces, including data exports and forwarding. See the
[native SDK](native-sdk.md) and [native PE](native-pe.md) guides.

## Initialization and lifetime

`wani_initialize_guest` initializes the SDK process, arguments and environment,
then attaches the CRT. CRT attachment initializes its heap, locks, TLS index,
locale, streams, arguments and clock state. Repeated SDK initialization preserves
that state. Custom entries use the same initialization path.

The standard C entry runs exit callbacks, flushes streams and exits the process
when main returns. Remaining guest threads terminate with that process.
Wasm constructors run after CRT attachment and before the call to main.
Native startup uses the application's entry point and static TLS callbacks.
An application's CRT startup runs its constructors before main.
`exit` also runs callbacks and flushes streams. `_exit` ends the process directly.
Wine creates thread data lazily and preserves the SDK's LastError field.
Returning from a guest thread or calling `ExitThread` sends backend DLL/TLS
notifications, runs FLS callbacks, releases CRT data, and then clears thread
objects and activation contexts. Native PE cleanup keeps the guest TEB and
static TLS active for these callbacks. `guest/crt-thread.c` publishes thread
handles through an atomic start handshake and uses the existing guest thread facility. Wine retains `_endthread`
handle closure and TLS cleanup. Stack-size, suspended
creation and process-creation limits follow the underlying SDK interfaces.

## Services

Memory, string, conversion, sorting, formatting, scanning, environment, locale,
time, math, allocation and stream implementations come from the compiled Wine
sources. Wasm application links report unresolved dependencies as link errors.
Native module interfaces come from Wine's complete PE export tables.

CRT allocation uses the existing guest process heap. Standard streams and file
descriptors use the existing guest handles. File I/O retains mount, access,
sharing, write-budget and memory limits. Opening an existing file accepts the
supported file-attribute bits, as required by CRT read-only opens.

NLS queries, Unicode classification, case mapping, collation and code-page
conversion use a bounded broker text service. Its records contain fixed-width
fields and counted data. The worker validates guest memory; the broker validates
record lengths, alignment requirements and locale termination before calling
Windows. Locale enumeration invokes application callbacks in the guest.
The [machine profile](machine-profile.md#nls-scopes-and-encoding) selects the
guest locale and code-page defaults. Each CRT retains its own locale state.
The wasm64 worker remains NT-only. The native PAL restores the host TEB before
host runtime calls. Each Wine CRT DLL owns its guest CRT state.

The C ABI follows the selected compiler data model with Windows interface
types from Wine. `WCHAR` is 16 bits and `LONG` is 32 bits. Wasm traps retain
the engine's trap behavior. Native x64 C SEH uses function tables and the
native register-context adapter. Native C++ tests cover MSVCRT FH3 and FH4,
mixed metadata frames, cross-DLL propagation, rethrows, destructors and thread
state isolation. CRT language handlers enter the guest TEB view when the
Windows dispatcher calls them. Uncaught exceptions fail the worker; a
`noexcept` violation calls the CRT termination handler. Additional C++ ABI
features require separate acceptance tests. Explicit
`signal` and `raise` use `guest/crt-signals.c` on Wasm and Wine's CRT DLLs on native x64.
Ctrl+C and Ctrl+Break enter through the guest console handler and dispatch
SIGINT and SIGBREAK on independent guest threads. Disposition changes use
atomic operations. Console delivery preserves the installed handler; explicit
`raise` retains its reset behavior. Wasm SDK links use `--table-base=2` to reserve
the null and SIG_IGN function-pointer values. Manual SDK links must use the
same table base for Wasm modules.

Wine's `except.c` is outside the shared source manifest. The guest signal
adapter supplies per-thread exception state and termination handlers. Native
C SEH uses `guest/native-exceptions.c` and the Windows execution adapter.
Native x64 CRT `setjmp`/`longjmp` use the packaged Wine implementations.
Frame-aware jumps use the native unwinder and run C SEH `finally` handlers.
The Wasm SDKs do not provide `setjmp`/`longjmp`.
Wine's numeric conversion and formatting retain Windows CRT precision.
The adapter consumes and stores the compiler's `long double` representation for
`%L` conversions, with Wine's double-precision conversion algorithms.

## C and Windows type widths

| Type | wasm32 | wasm64 default | wasm64 LLP64 | Native x64 |
| --- | ---: | ---: | ---: | ---: |
| `int`, `LONG`, `DWORD` | 32 bits | 32 bits | 32 bits | 32 bits |
| C `long` | 32 bits | 64 bits | 32 bits | 32 bits |
| Pointer, `size_t` | 32 bits | 64 bits | 64 bits | 64 bits |
| `WCHAR` | 16 bits | 16 bits | 16 bits | 16 bits |

The default wasm64 source ABI is LP64. Native x64 uses LLP64. Source code must use
the declared Windows types for interface records and pointer outputs. Do not
replace `LONG*` or `DWORD*` with C `long*`.

For Windows sources that require LLP64, build the compiler in
[`tools/clang-package`](../tools/clang-package/README.md). Set `WANI_CLANG` to
its `clang` path for Linux/WSL builds or its Windows-local `clang.exe` path
for Windows builds. Windows CMake builds also accept
`WANI_CLANG_EXECUTABLE`. The wasm64 SDK then uses 32-bit C `long`, 64-bit
pointers and 64-bit `size_t`. The compiler defines `__WANI_LLP64__`.
The SDK's `c-abi.txt` records the selected data model. The application build
requires the matching compiler. Rebuild all application objects when changing
the data model. The PE discovery and Zig adapters use the same type widths.
wasm32 retains its standard C data model.

Variadic arguments require the exact type consumed by the callee. A formatter
implemented in application C can read `%lu` with `va_arg(ap, unsigned long)`.
When passing a `DWORD` to that formatter, cast it to `unsigned long`, or use a
32-bit conversion and pass `unsigned int`. Pointer arguments after a wrongly
typed integer can also be read from the wrong slot. The Wine CRT retains its
Windows numeric type and format conventions, including 32-bit `%l` integer
conversions. For cross-platform diagnostics, use `%u` with an explicit
`unsigned int` cast for `DWORD`, and `%llu` with an `unsigned long long` cast
for 64-bit integers. Custom formatters need their own source-level type audit.

The runtime regression test checks the compiler data model, a variadic error
record with adjacent integers and strings, fixed-width CRT output and a real
system error message.

The [patch maintenance guide](../patches/wine/README.md) records the small CRT
platform hooks, independent varargs patch and Wine update procedure. SDK version
queries live in `guest/version.c` and use the read-only host version snapshot;
logging policy lives in `guest/wine-debug.h`.
The CRT port uses WANI hooks for invalid parameters, thread state and execution
callbacks. The patched sources remain in the SDK build directory.

## Guest floating state and translated Windows argument lists

Each thread owns raw x87 control/status and MXCSR state. Public UCRT, private
UCRT and MSVCRT share this record. Translated SDK calls select the machine's
record; callbacks retain their changes. New threads start with Windows defaults.
Control/status APIs preserve Windows flag encodings, PE32 precision and ambiguous
control words. Wasm arithmetic keeps its Wasm rounding and exception contract;
storing Wasm guest control state does not change host arithmetic behavior.
Native x64 CRT control/status calls read and update the active hardware MXCSR.
The translator rejects floating instructions outside its model capability.

Translated PE `__stdio_common_vfprintf` and wide, positional and secure variants use Wine's
formatter with checked guest-memory readers. PE32 uses four-byte argument slots
with eight-byte values where required; PE64 uses eight-byte slots. Windows long,
pointer, double and long-double widths remain independent of the SDK C ABI.
Guest strings are copied with precision bounds, and count writes use checked
memory with the requested integer width. Ordinary `%n` starts disabled and its
enable state is shared by public/private UCRT. Secure and positional variants
reject `%n` even when ordinary count output is enabled.

FILE pointers must identify existing SDK streams. Stream records use the
existing low-address VM allocator, so returned identities fit PE32 and PE64.
Both the standard stream pool and dynamic blocks use the same placement rule.
These pointers are opaque CRT identities; guest structure-field access requires
the guest's actual FILE layout and is outside this adapter contract.
Default/thread locales use
the current CRT locale. Unregistered FILE pointers and explicit locale records
return an execution capability error. Reserved guest memory returns a memory
fault through the PE context. String, field-width and precision work is limited
to one MiB per conversion. Total formatted output is limited to 1,048,576
characters. Oversized requests return a resource-limit error.
PE contexts provide read/write callbacks for these argument and string accesses.
Wasm C callers continue to use their compiler's own variadic ABI.
Other Windows va_list functions remain unavailable to PE callers until they
have an explicit argument adapter. SDK discovery records that reason.
Standard-rounding floating conversions currently require round-to-nearest;
other guest rounding modes return Capability. The ordinary legacy-rounding
formatter retains Wine's mode-independent half-away behavior.

PE common string scanners use the same Windows argument reader and checked
stores. They retain guest pointer widths, secure destination capacities, count
destination widths, suppressed assignments, scansets and finite input lengths.
Windows long-double destinations use eight bytes. The UCRT legacy-wide option
selects the default character destination encoding. Same-encoding strings and
ASCII conversion are supported; non-ASCII cross-encoding conversion, explicit
locale objects, hex-float scanning, legacy nan/inf mode and directed floating
rounding report Capability. Input, format, width and output work retain the
adapter's one-MiB resource limit. Wasm C scanner calls keep their native va_list.

Common narrow/wide buffer formatting uses the same parser and checked stores.
Default, legacy termination and standard snprintf options retain their distinct
truncation and size-query results. Secure variants reject count output, clear
the first character on truncation and report an invalid parameter. Capacity is
in output characters, including the terminator when the mode requires it.

## Verification

The `c_runtime` CTest case runs the same C source as a Windows reference,
wasm32, wasm64, and both native WANI entry paths when configured.
`native_crt` runs the two native paths separately. It checks allocation growth, shrink, overflow and failed-reallocation
preservation; overlapping moves; string conversion, sorting and floating-point
formatting; binary and CRLF file I/O; EOF, seek and pushback; concurrent CRT
threads and independent errno; locale changes and code-page conversion; and
callback, flush and immediate-exit behavior. Each process has a separate test
directory. File bytes, process output and exit values have explicit expectations.

The `text_service` case compares broker NLS results with Windows for several
locales, size queries, exact and short capacities, numeric locale results,
Unicode case mapping, invalid UTF-8 and malformed request records.

Run the normal Windows build and CTest suites as described in
[verification](verification.md). Both `scripts/build-sdk.sh` and the Windows SDK
build require Zig on PATH for compiler-rt. Native builds use LLVM, MinGW-w64
and Wine's module build system. The Windows Wasm SDK build accepts
`-ZigExecutable` to select its executable.
