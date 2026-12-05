# Win32 application integration

## Delivery contract

A user can build a simple C program that includes `windows.h`, uses Win32 file APIs, and has an ordinary `main` function. The same application source must build against the Windows SDK for a native reference and against the WANI guest SDK for WebAssembly execution. Application code must not call WANI imports or supply a WANI-specific entry point.

WINE's pinned file implementations run inside guest linear memory. A guest NT adapter maps their requests to broker capabilities. The wasm32 worker uses upstream Wasmtime and the Windows runtime libraries. The wasm64 worker loads only NTDLL. The application and WINE remain WASM code. The existing broker retains authority over paths, handles, and quotas.

The first application transforms binary data through `CreateFileW`, `ReadFile`, `WriteFile`, and `CloseHandle`. Relative `input/` and `output/` prefixes name the two grants; I: and O: provide drive aliases. It supports existing input files and exclusive creation of output files. Unsupported operations must produce explicit errors. The SDK startup object calls `main` and returns its status through the runtime entry point.

## Implementation gates

- [x] Pin WINE as a read-only submodule and retain license/source provenance.
- [x] Compile the complete WINE `kernelbase/file.c` translation unit to wasm32.
- [x] Implement the guest NT adapter, UTF-16 path conversion, handle positions, and last-error state.
- [x] Build the same Win32 application source with MSVC and the guest compiler.
- [x] Compare native and WANI behavior with real files.
- [x] Build an SDK and example with complete build and WINE relinking instructions.
- [x] Re-run runtime isolation tests and validate SDK build outputs.

## Semantic risks and discriminating checks

- Win32 synchronous reads without `OVERLAPPED` succeed with a zero-byte result at EOF. With `OVERLAPPED`, the call reports `ERROR_HANDLE_EOF` and records `STATUS_END_OF_FILE`. Check the final short read and the following read separately.
- Win32 handles carry a current position; the broker API uses explicit offsets. Check repeated reads, short final reads, zero-length I/O, and independent handles to the same file.
- Win32 `ReadFile` clears the returned count on failure; the low-level WANI ABI preserves it. Check denied operations with a nonzero sentinel count.
- UTF-16 paths require surrogate-pair handling. Check BMP and supplementary characters, unpaired surrogates, and both sides of the path-byte limit.
- Check that overwrite, delete-on-close on an existing input, asynchronous opens, event-backed requests, and paths outside I:/O: fail under the grant policy.
- Guest handle-table reuse must not revive stale Win32 handles. Check close/reopen and subsequent use of the old value.
- WINE status translation must match Windows for common file errors. Compare missing files, existing output, denied access, invalid handles, and invalid parameters against the native reference.

The delivery gates are verified by the tests and SDK build-output checks described below.

## Verification

The integrated build registers `win32_application` and `wasm64_win32_application`.
These suites run the same application and API test sources as MSVC executables
and WASM guests. They compare output names and bytes and test synchronous EOF,
explicit offsets and completion records, position advancement, zero-length
reads, denied reads and writes, invalid handles, existing-output errors,
Unicode supplementary filenames, and multi-request writes. See the
[verification guide](verification.md) for the test commands.

Additional checks cover unsupported operations, exact 4096-byte path acceptance and 4097-byte rejection, multi-request reads, independent handle positions, stale handles after reopening, and malformed surrogates. The build validates the pinned unmodified WINE checkout.

The `tests/sdk.ps1` test compiles and runs Win32 applications against the
built SDK. It checks both standard C `main` forms. It also checks that an
unresolved API or an invalid number of entry points leaves an existing output
module intact. Pass `-ZigExecutable` to run the same checks with `zig cc`.
The `unprivileged_runtime` test runs the uppercase example under a
medium-integrity restricted token.

The SDK builds the complete WINE file, volume, memory, process,
synchronization, and bcryptprimitives translation units. The linker removes
unreachable functions and reports unresolved dependencies of retained
functions. `tests/file-operations.c` and `tests/nt-files.c` compare file
metadata, seeking, resizing, flushing, explicit NT offsets, and append with
native Windows. See the [NT coverage contract](nt-coverage.md) for the current
entry points, supported parameter modes, and limits.

Directory searches run through WINE find APIs and brokered
`NtQueryDirectoryFile`. The checked-in source patch adapts `FindClose` for WASM
and checks critical-section allocation failure. The `directory` suite adds
native comparisons, buffer and cursor boundaries, Unicode/wildcard coverage,
reparse denial, heap exhaustion, and an end-to-end scanner. See
[directory enumeration](directory-enumeration.md).
