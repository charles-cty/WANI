# Command-line application interface

Use `run-pe` or `run-native` for [x64 PE images](native-pe.md) with the
[native runtime package](native-sdk.md). Native execution retains mounts,
resource grants, worker limits and the session deadline. Fuel, AOT cache and
translation options require the Wasm `run` command.

WANI supports C command-line applications with arguments, Win32 file access, optional standard input, and separate standard output and standard error.

Use `--machine PATH` to load a [machine profile](machine-profile.md). The family
shares its resolved locales, code pages, time zone, and resource identity scope.
Use `wani machine template|probe [--output PATH]`, `wani machine validate PATH`,
`wani machine effective PATH`, or `wani machine diff LEFT RIGHT` to manage it.

One invocation owns one [broker process family](broker-processes.md). Use
`--workers N` to bound simultaneous guest processes, including the root (default
16, maximum 64). `--memory-mib` and `--handles` bound family guest capacity.
`--host-memory-mib N` bounds aggregate native worker and compiler job memory
(default 8192 MiB, maximum 65536 MiB). `--process-report PATH` writes final
process counts, identities, relationships and exit codes to a native path.

`wani run module.wasm [mount and runtime options] -- [guest arguments]` separates runtime options from application arguments. Argument zero uses the image's absolute guest path when an existing mount exposes the image. Otherwise it retains the supplied module path. Windows UTF-16 arguments are converted to UTF-8 with invalid sequences rejected. Empty arguments remain empty. Limits are 1,024 arguments including argument zero and 65,536 bytes including all NUL terminators.

For native PE execution, a mapped program path uses Windows backslashes.

Use `--mount GUEST HOST` for a writable directory mount, or `--mount-ro GUEST HOST`
for a read-only mount. Repeat the option to build the session namespace.
`--cwd GUEST` selects the initial absolute guest directory, default `C:\`.
The mount table supplies missing mount points and intermediate directories.
The last mount at a point wins; more specific mounts own their subtrees. Missing
entries do not fall through. See [mount semantics](namespace.md).

SDK startup uses the internal `startup_read` service with the argument selector to retrieve a NUL-separated argument block. Startup constructs writable `argc`/`argv` data and a terminating null pointer. Wasm supports both standard C main forms through Clang's entry symbols,
without linking WASI libc. Native SDK startup calls C main after CRT
initialization and application constructors. Native PE startup calls the
image's entry point. All external calls require an available implementation.

`GetCommandLineW` returns a stable UTF-16 string built from those original
guest arguments using Windows quoting rules. The program argument is the module
path. The string preserves argument values, including empty arguments and
literal quotes. It can use different quoting from the launcher's command line.
The guest allocates the string on its first command-line query. If allocation
fails, `GetCommandLineW` returns null with `ERROR_NOT_ENOUGH_MEMORY`.
`GetCommandLineA` returns a stable copy encoded in the host ANSI code page.

Pass `--env NAME=VALUE` before `--` to set a guest startup variable. Repeat the
option for each variable. For example, `--env 'REPORT_MODE=summary' --env 'LABEL='`
sets one nonempty value and one empty value. The first equals sign separates
the name and value. Names must be nonempty and unique under case-insensitive
comparison. Quotes used by the calling shell preserve spaces in the value.
The startup block is limited to 32,767 UTF-8 bytes including terminators.
Only variables supplied with `--env` enter the guest's initial environment.
Without this option, the initial environment is empty.

Use `SetEnvironmentVariableW` and `GetEnvironmentVariableW` to update and
query UTF-16 values. Names are
case-insensitive. An empty string stores an empty value, and a null value
deletes the entry. `GetEnvironmentStringsW` returns a snapshot that can be
released with `FreeEnvironmentStringsW`. `SetEnvironmentStringsW` replaces
the block with a double-NUL-terminated list of `name=value` entries.
`ExpandEnvironmentStringsW` substitutes `%NAME%` using the current
guest block, preserves unknown names, and returns the required length
including the terminating NUL.

`GetEnvironmentVariableA`, `SetEnvironmentVariableA`, and
`ExpandEnvironmentStringsA` use the host ANSI code page. ANSI query lengths
count bytes. `GetEnvironmentStringsA` returns an OEM-encoded snapshot,
which can be released with `FreeEnvironmentStringsA`. Use
`SetEnvironmentStringsW` to replace the complete block.

`GetStdHandle(STD_OUTPUT_HANDLE)` and `GetStdHandle(STD_ERROR_HANDLE)` return guest-local stream handles. `WriteFile` routes writes through the broker. Redirected outputs preserve bytes and keep channels separate. No host standard handles enter guest memory. Closing a guest stream disables it locally. Writing to a closed pipe reports `ERROR_BROKEN_PIPE`. Console output uses the host console's byte encoding.

The guest inherits the launcher's available stdin, stdout and stderr by default.
Pass `--no-stdin`, `--no-stdout` or `--no-stderr` before `--` to disable each
stream independently. A disabled or unavailable stream has a `NULL` standard
handle. These options also apply to child workers. They control guest streams;
broker error messages still use the launcher's stderr.

Standard input can be a redirected file, a pipe or a console.
`GetStdHandle(STD_INPUT_HANDLE)` returns a guest-local handle when input is
available and `NULL` otherwise. `ReadFile` reads bytes
sequentially and reports EOF as a successful zero-byte read. A zero-length read
consumes no input. Reads and writes remain subject to the session deadline.
For disk input, `GetFileSize` and `GetFileSizeEx` report the file's full size
without advancing the read position. `SetFilePointerEx` sets the position for
subsequent reads, and an explicit NT read offset selects the position for one
read. `CreateFileMappingW` can create a read-only or copy-on-write section
from the disk input handle. Pipes and consoles use sequential reads.

Console input is available through the inherited standard input handle. On this handle,
`GetConsoleMode` reports the native input mode, and `GetConsoleCP` reports its
input code page. `ReadConsoleW` reads UTF-16, and `ReadConsoleA` and `ReadFile`
read bytes in the native console input code page. Console reads use the
existing input mode, which controls line editing and echo. Pass null for
the `ReadConsole` input control. The per-call limit is 32,768 UTF-16 code
units or 65,536 bytes. Zero-length reads consume no input.

`GetFileType` distinguishes disk files, pipes, and character devices on
open standard stream handles. Unavailable or closed stream handles report
`FILE_TYPE_UNKNOWN` and `ERROR_INVALID_HANDLE`.

Use `GetConsoleMode` on an inherited stdout or stderr handle to check whether
it is a Windows console. For a console, `GetConsoleOutputCP` reports its
encoding. `WriteConsoleW` writes UTF-16, and `WriteConsoleA` writes bytes in
the console output code page. Pass a null reserved argument. A call accepts
up to 32,768 UTF-16 code units or 65,536 ANSI bytes. Text output uses the
shared standard-output budget. For a file or pipe, use `WriteFile` to write
the byte encoding chosen by the application.

`GetConsoleScreenBufferInfo` reports the buffer size, cursor position,
maximum window extent, viewport, and text attributes for an inherited stdout
or stderr console handle.

Use `SetStdHandle` to bind a guest handle to standard input, standard output,
or standard error. `SetStdHandleEx` can also return the previous binding.
Pass null to clear a slot. Changing a slot preserves the lifetime and access
rights of both handles. For example, a writable guest file bound to standard
output still uses the ordinary file-write budget. An invalid handle value can
be stored in a slot. An operation on that handle returns an error when it
checks the handle. Slots that still refer to a closed inherited stream
return null from `GetStdHandle`.

`GetStartupInfoW` and `GetStartupInfoA` return `STARTF_USESTDHANDLES` and the
guest's current standard-handle bindings. A field starts null when its stream
is unavailable or disabled. Closing a handle leaves its stored binding.
Desktop and window title fields are null.

`GetErrorMode` and `SetErrorMode` read and update the guest process error
flags. The initial Win32 mode is zero. `SetErrorMode` returns the previous
mode and preserves `SEM_NOALIGNMENTFAULTEXCEPT` once it is set. Host I/O
errors are returned to the application without a dialog.

The two output streams share a cumulative budget equal to `--write-mib`, separate from the file-write budget. Individual broker requests remain limited to 65,536 bytes. Guest file I/O still uses the existing capability and streaming implementation.

Use `OpenProcess` with `GetCurrentProcessId()` to obtain a real guest handle.
Choose query, set-information, or terminate access for the operation. The
handle is local to the guest and supports `CloseHandle` and `DuplicateHandle`.
`ProcessIdToSessionId` reports session zero for the current guest.

The launcher returns all 32 bits of the application exit code. Return from
`main`, call `ExitProcess`, or call `TerminateProcess` with
`GetCurrentProcess()` or a guest handle with `PROCESS_TERMINATE`. Session
completion releases remaining file handles,
including handles marked for deletion on close. Engine and transport
failures produce runtime diagnostics. The session transport
carries application status separately from worker status at completion.

The `arguments` suite checks empty strings, quotes, spaces, Unicode, exact
argument-count and byte limits, overflow rejection, and raw startup environment
transfer. `commandline` compares ordinary C/Win32 source built natively and for
WANI, including the command-line query, startup environment, standard-handle
replacement, binary stdout, separate stderr, and exit code 37. `streams` checks
binary stdin, EOF, disabled input, unbinding and restoring standard input,
shared output quotas, closure, broken pipes, and blocked reads and writes.
The suite also checks console text, event counts, peek and read behavior,
and blocked input deadlines through a Windows pseudoconsole. It verifies
that disabled input cannot read a console and that console output calls reject
redirected pipes. `standard_streams` checks default inheritance and all eight
combinations of disabled streams on wasm32, wasm64 and configured native backends.
