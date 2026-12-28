# Win32 application integration

## Application contract

A C application includes `windows.h`, calls supported Win32 APIs and supplies
a standard `main`. The same source can build against the Windows SDK as a
reference, the WANI Wasm SDK, or the WANI native SDK. Existing x64 PE images
can use `run-pe` when their imports are available in the native catalog.

All SDK builds use the shared Wine source plan, guest NT services and broker.
The wasm32 worker uses upstream Wasmtime; the wasm64 worker uses the WANI
native-address extension. Native x64 code calls the SDK in `wani-win32.dll`.
The broker retains authority over paths, handles and resource budgets.

The uppercase example uses `CreateFileW`, `ReadFile`, `WriteFile` and
`CloseHandle`. Its `input` and `output` paths are ordinary relative names.
Explicit mounts and `--cwd` select their guest locations; drive aliases require
explicit mounts. The output file is created exclusively. Unsupported operations
return errors. Standard SDK startup initializes the CRT, runs constructors and
main, then completes normal CRT shutdown with main's exit status.

## Semantic risks and discriminating checks

- Win32 synchronous reads without `OVERLAPPED` succeed with a zero-byte result at EOF. With `OVERLAPPED`, the call reports `ERROR_HANDLE_EOF` and records `STATUS_END_OF_FILE`. Check the final short read and the following read separately.
- Win32 handles carry a current position; the broker API uses explicit offsets. Check repeated reads, short final reads, zero-length I/O, and independent handles to the same file.
- Win32 `ReadFile` clears the returned count on failure; the low-level WANI ABI preserves it. Check denied operations with a nonzero sentinel count.
- UTF-16 paths require surrogate-pair handling. Check BMP and supplementary characters, unpaired surrogates, and both sides of the path-byte limit.
- Check that an overlapped open cannot bypass read-only mounts. Test event completion, IOCP posting, cancellation and APC delivery on permitted transfers.
- Guest handle-table reuse must not revive stale Win32 handles. Check close/reopen and subsequent use of the old value.
- WINE status translation must match Windows for common file errors. Compare missing files, existing output, denied access, invalid handles, and invalid parameters against the native reference.

## Verification

The `win32_application` suite runs each Windows reference once and compares it
with both Wasm builds of the same application and API test sources.
`execution_targets` adds WANI native SDK and native PE checks for binary output,
read-only mounts, handle limits and write quotas. It
compares output names and bytes and tests synchronous EOF,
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
`NtQueryDirectoryFile`. The checked-in source patch adapts `FindClose` for the guest SDK
and checks critical-section allocation failure. The `directory` suite adds
native comparisons, buffer and cursor boundaries, Unicode/wildcard coverage,
reparse denial, heap exhaustion, and an end-to-end scanner. See
[directory enumeration](directory-enumeration.md).
