# Command-line application interface

WANI supports C command-line applications with arguments, Win32 file access, and separate standard output and standard error. External validation applications remain outside this repository.

`wani run module.wasm input output [runtime options] -- [guest arguments]` separates runtime options from application arguments. Argument zero is the module path supplied to the command. Windows UTF-16 arguments are converted to UTF-8 with invalid sequences rejected. Empty arguments remain empty. Limits are 1,024 arguments including argument zero and 65,536 bytes including all NUL terminators.

The guest ABI provides `arguments_size` and `arguments_get` to retrieve a NUL-separated argument block. Startup constructs writable `argc`/`argv` data and a terminating null pointer. Both standard C main forms are supported through Clang's wasm entry symbols. The compiler uses hosted C entry lowering without linking a host C runtime. All external calls still require an explicit implementation.

`GetStdHandle(STD_OUTPUT_HANDLE)` and `GetStdHandle(STD_ERROR_HANDLE)` return guest-local stream handles. `WriteFile` routes writes through the broker. Redirected outputs preserve bytes and keep channels separate. No host standard handles enter guest memory. Closing a guest stream disables it locally. A closed pipe reports `ERROR_BROKEN_PIPE`; blocked writes remain subject to the session deadline. Standard input is not implemented. Console output uses the host console's byte/code-page behavior; WANI does not change its encoding or translate application bytes.

The two output streams share a cumulative budget equal to `--write-mib`, separate from the file-write budget. Individual broker requests remain limited to 65,536 bytes. Guest file I/O still uses the existing capability and streaming implementation.

Normal application exit values now return through the launcher without a runtime-error diagnostic. Engine and transport failures remain runtime errors. Completion carries application status separately from worker status; the internal startup transport version is 2. Public guest imports retain module name `wani_v1`.

The `arguments` suite checks empty strings, quotes, spaces, Unicode, exact argument-count and byte limits, and overflow rejection. `commandline` compares ordinary C/Win32 source built natively and for WANI, including binary stdout, separate stderr, and exit code 37. `streams` checks shared output quotas, closure, broken pipes, and blocked-output timeouts.

An external CRC32 utility was compiled from identical source for native Windows and WANI. It reads files in 32 KiB chunks through `CreateFileW`/`ReadFile` and uses `GetStdHandle`/`WriteFile` for output. Nine input cases cover empty input, the standard `123456789` vector, random binary data around 32 KiB and 64 KiB boundaries, and a file larger than 1 MiB. Native and WANI stdout, stderr, and exit values match; CRC32 values also match an independent .NET gzip footer oracle. Usage errors and missing-file continuation match. The utility accepts ASCII paths and needs no WANI-specific application calls. Its source, binaries, and harness stay outside this repository; only the validation record is retained.
