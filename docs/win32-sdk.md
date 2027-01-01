# Build and run Win32 C programs

The guest SDK builds wasm32 and wasm64 C programs that define either
`int main(void)` or `int main(int argc, char** argv)`.
It supports a subset of Win32 for files, directories, volumes, standard streams,
the current process, memory, threads, clocks, and system random numbers. The
[NT coverage guide](nt-coverage.md#coverage-audit) describes the supported
operation modes and their limits. The SDK links Wine CRT C sources and its
musl math dependencies into the guest library. See [the C runtime guide](c-runtime.md)
for initialization, threading, I/O and toolchain details. Native x64 execution
uses the [native SDK](native-sdk.md) or [native PE loader](native-pe.md).
Translated PE execution requires the [host translation adapter](host-translation.md).
See [command-line interfaces](commandline.md)
for arguments, the environment, streams, and exit codes.

Win32 file operations call WINE and then the guest NT adapter. SDK startup and
the NT adapter use the [internal guest ABI](runtime-design.md#internal-guest-abi).

Use PowerShell 7.4 or later and Windows WASI SDK 34. After
[building WANI and the Win32 SDK](../README.md#build-on-windows), run the
following commands from a Windows-local source checkout.

```powershell
.\scripts\compile-win32.ps1 -SourceFiles .\examples\win32\uppercase.c -OutputFile .\build\application.wasm -WasiSdkDirectory C:\Tools\wasi-sdk-34.0-x86_64-windows
New-Item -ItemType Directory input, output
[IO.File]::WriteAllText("$PWD\input\input.bin", 'Hello, Win32!')
.\build\wani.exe run .\build\application.wasm --mount-ro 'C:\' $PWD --mount 'C:\output' "$PWD\output" --cwd 'C:\'
Get-Content .\output\output.bin
```

`-SourceFiles` accepts one or more `.c` paths. Include `windows.h` in the
application. The SDK defaults to wasm32. Pass `-AddressBits 64` to build
wasm64. The SDK selects 32-bit or 64-bit pointers with the matching Windows
structure layouts. Both widths use 32-bit `LONG`, 16-bit `WCHAR`, and
little-endian memory. The compiler defines `WIN32_LEAN_AND_MEAN`.

The script requires exactly one standard C `main` and rejects missing link
dependencies. Some declarations in the WINE headers have no implementation
in the SDK. Some functions link successfully and then reject unsupported
operations at runtime.

An embedded execution engine can call `wani_swap_last_error_storage` to use a
caller-owned `uint32_t` as the current thread's LastError field. `GetLastError`,
`SetLastError` and SDK error reporting then use that field. Direct reads and
writes by the embedded program observe the same value. The function returns
the previous selection and copies no values. Null selects the SDK TEB. Restore
the saved selection before releasing its storage. Each thread has its own
selection. This interface permits PE32 and PE32+ execution engines to use their
own TEB layout with the same wasm64 SDK.

## PE execution adapters

The SDK also exposes `wani-pe.h` and the [PE export manifest](pe-manifest.md)
for an embedded PE execution engine. `sdk/pe/discover.py` combines public C declarations, the
pinned Wine DLL export definitions and defined SDK symbols. It checks each
function's link dependencies. Zig translates `sdk/pe/api.h` and instantiates
typed calls in `sdk/pe/bridge.zig`; discovery emits metadata only.
`sdk/pe/exports.inc` contains execution services and explicit adapters.
The `pe_only` list in `sdk/pe/policy.json` identifies explicit adapters that
use PE executor callbacks without a native SDK symbol. For example,
`IsBadStringPtrA` and `IsBadStringPtrW` probe guest memory up to the first
null character or the specified character count. The native SDK export
table excludes these adapters.
The Windows SDK build uses MSVC for the override metadata utility and the
WASI SDK's Clang, nm and linker for discovery. Both SDK builds require uv.

The SDK builds Wine's `kernelbase/string.c` and registers `user32.dll` for
string APIs. Both native and translated callers can use `CharUpperBuffW`,
`CharNextExA` and `IsCharAlphaW`. The SDK uses its code page and character
classification services for lead byte ranges and letter classification.
`RtlGetVersion` uses the same guest version as `GetVersionExW`.

The catalog identifies execution-engine services for LastError, process exit,
module loading, dynamic TLS, exceptions and CRT callbacks. The PE executor
owns dynamic TLS indices and the TEB of each guest thread. It also stores
`__setusermatherr` handlers in the corresponding CRT domains. Wine reports
math errors through the selected PE context. The executor adapts the record
and calls the guest handler with the guest calling convention.
Ordinary SDK entries use
`wani_pe_invoke(context, id, arguments, count, result)`. The adapter owns
PE32 structure conversion and pseudohandle conversion. It calls the same Wine
functions as SDK C applications. Shared-layout records, SECURITY_ATTRIBUTES,
OVERLAPPED, pointer-sized slots and supported handle arrays use common rules.
Const inputs are not copied back. `wani_pe_find_export` resolves catalog IDs
by DLL, public name and guest width. UINT32_MAX denotes an unavailable adapter.
Opaque PE32 handles use stable process-lifetime tokens and one codec for scalar
arguments, results, handle arrays and synchronous callbacks. Pseudohandles retain
their signed meaning. HMODULE, HLOCAL and HGLOBAL retain pointer semantics.
VirtualQuery converts the PE32 28-byte record and checks capacity before writing.

The catalog includes DLL membership, public aliases, ordinals, guest
architectures and calling conventions. Unnumbered names have synthetic per-DLL
ordinals. Architecture-specific aliases retain their separate implementations.
The ABI identity covers export metadata, type layouts and adapter sources.
Missing declarations, link dependencies, callback adapters and machine ABI
features have explicit diagnostics. `sdk/pe/policy.json` records execution-state
and PE32 mode restrictions. New ordinary APIs require no manual catalog entry.
The manifest schema specifies the required fields and the callback context
layout. The SDK also checks its exact ABI identity at the execution boundary. SDK GetProcAddress resolves through
the generated native export table. PE callers use the generated machine ABI
adapters. DLL identities derive from Wine specifications and the explicit
execution-export declarations in `sdk/pe/policy.json` for newer executor APIs.
`FlsGetValue2` shares executor-owned FLS values and preserves LastError for all
indices. Critical-section adapters use the 24-byte PE32 layout, including
recursive ownership, wait/wake operations, spin counts, and debug records.
PE32 SDK calls constrain heap allocation and reallocation to 32-bit addresses,
including internal SDK allocations. Nested calls restore the previous constraint.
PE32 section views also fit in the 32-bit address range. With a wasm64 SDK,
PE32 callers receive persistent arrays of 32-bit pointers for the narrow and
wide argument vectors and initial environments. Each array ends with a null
pointer. The argument accessors return the address of the pointer variable.
The initial environment accessors return the array address directly.
Startup-info adapters write the 68-byte PE32 layout, encode standard handles,
and keep returned strings and runtime data in PE32-addressable storage.
Code-page information uses its fixed 20-byte layout at both PE widths.

The execution context supplies guest address width and a synchronous guest callback
entry. Arguments use 64-bit slots with width 0 for a guest pointer, 4 for a
32-bit scalar and 8 for a 64-bit scalar. `CopyFileExW` uses this interface for
its nine progress arguments. The execution engine constructs guest callback
frames and restores suspended registers. A callback can call the SDK and
trigger another callback synchronously.

`wani_pe_register_control_executor` installs a process-lifetime executor for
console handlers. Its `thread_enter` creates independent machine state and
per-thread code bindings on the guest control thread. `invoke` uses that state
for the handler chain, and `thread_leave` releases it. The executor context
must remain live until guest shutdown completes. An unregistered execution
engine receives ERROR_NOT_SUPPORTED when it registers a PE console handler.
The adapter tests validate this contract for both PE address widths.
Win32Wasmify supplies the executor, independent machine state, TEB, TLS, and
native stack for each control thread. A code specialization can depend on thread
state, so the host translation service must be available for new thread contexts.

PE message adapters decode machine va_list and argument arrays, including
reordered strings, 32-bit values and 64-bit values. PE32 uses sequential
four-byte words; PE32+ uses eight-byte slots. Image message tables supply
resource templates. Allocated PE32 message
results are returned only when their address fits in 32 bits.

Both PE32 and PE32+ native-address engines link the wasm64 SDK. PE32 null-address
allocations use WANI's `WANI_VM_ADDRESS32` constraint. Logical execute
permissions are specified in [native address memory](native-address-memory.md).
The SDK exposes a catalog ABI for checks against the compiled engine and the
[application package](host-translation.md#application-packages).

## Threads

The stack sizes, raw Wasm entry behavior and fuel rules in this section apply
to Wasm execution. Native x64 uses Windows thread stacks and the
[native runtime lifecycle](runtime-design.md#shared-state-and-backend-responsibilities).
Closing a thread handle leaves execution active on all backends.

`CreateThread` accepts a start routine and an argument. Stack hints up to
64 KiB use the runtime's 64 KiB secondary stack. A zero hint selects that same
stack. Use zero or CREATE_SUSPENDED for creation flags, and null for security
attributes. `ResumeThread` starts a suspended thread and returns its previous
count. `CreateRemoteThread`
and `CreateRemoteThreadEx` accept the same parameters with `GetCurrentProcess()`
or a current-process handle with `PROCESS_CREATE_THREAD`. Pass a null
attribute list to `CreateRemoteThreadEx`. Each secondary thread receives a
64 KiB stack, an independent TEB, and C thread-local storage. Threads share
the process heap, address space, and global data.
Use `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, and `TlsFree` for dynamic TLS.
The SDK supports indices 0 through 1087. The CRT can reserve indices before
`main` starts. A successful read clears LastError even when the value is
null. Each allocation starts with a null value on every thread. On exhaustion
`TlsAlloc` returns `TLS_OUT_OF_INDEXES` and sets `ERROR_NOT_ENOUGH_MEMORY`.

Native SDK calls also provide 128 FLS slots through `FlsAlloc`, `FlsGetValue`,
`FlsGetValue2`, `FlsSetValue` and `FlsFree`. FLS cleanup runs callbacks before
CRT thread data is released. Translated PE FLS uses the executor's local
adapter and callback contract.

The process heap and critical sections serialize concurrent callers.
Synchronous file operations serialize changes to guest handles and file
positions. Duplicated file handles share their file position.

`WaitForSingleObject` supports polling, finite timeouts and indefinite waits
on thread handles. Read completion with `GetExitCodeThread` and release the
handle with `CloseHandle`. A thread supplies its exit code by returning from
the start routine or calling `ExitThread`. Closing the handle leaves the
thread running. Returning from C `main` finishes the CRT and exits the process,
including its remaining threads. A raw `wani_main` entry retains the runtime's
join-on-return behavior.
Calling `ExitThread` on the primary thread lets secondary threads continue.
Duplicated primary-thread handles signal completion and retain its exit code.
The last application thread supplies the process exit code.
The runtime import `process_exit_prepare` stops other guest execution and new
thread creation while the caller runs final cleanup. Repeated preparation by
that caller is permitted. Finish with `process_exit`; a competing exit cannot
resume guest code.
For a duplicate used by `GetExitCodeThread` or `GetThreadId`, request
`THREAD_QUERY_INFORMATION` or `THREAD_QUERY_LIMITED_INFORMATION`.
`ExitProcess` ends the session with the supplied code from any thread.
`SwitchToThread` asks the host scheduler to yield the calling thread's time
slice. It returns `TRUE` if the scheduler performed a yield.

`GetThreadId` and `GetProcessIdOfThread` report guest IDs.
`GetThreadPriority` reports relative native thread priority. `SetThreadPriority`
supports values from `THREAD_PRIORITY_LOWEST` through `THREAD_PRIORITY_HIGHEST`
and changes the worker thread's Windows scheduling priority. `GetThreadGroupAffinity`
reports mask 1 in group 0 and `GetThreadIdealProcessorEx` reports processor 0
in that group. `SetThreadAffinityMask` accepts mask 1. `SetThreadGroupAffinity`
accepts mask 1 or the default mask 0 in group 0. Both report the previous
guest affinity on success.

The guest supports SRW locks and condition variables. Use a shared lock for
readers and an exclusive lock for a writer. A condition wait always returns
with the lock held. `WaitForMultipleObjectsEx` supports mixed waits on
threads, child processes, events, semaphores, timers and mutexes. Use the
[thread pool APIs](nt-coverage.md#locks-and-thread-pool-callbacks) to
schedule work or callbacks on waits, timers and asynchronous I/O.
Use `SignalObjectAndWait` to signal an event, semaphore or owned mutex
and immediately check a second object. A timeout leaves the signal in effect.

## Shared mappings

Both widths support read-only, copy-on-write, and shared read-write anonymous
and file views. wasm32 views occupy linear memory. Unmapping replaces the view
with zeroed private storage and preserves the linear memory length. wasm32
fixed placement can reuse a released allocation at a 64 KiB aligned offset.
Other fixed-address views require wasm64. A direct write to a read-only view
raises a guest trap.
See [execution modes](execution-modes.md).

Create a page-file section with `CreateFileMappingW` by passing
`INVALID_HANDLE_VALUE`, null security attributes, a nonzero size, and
`PAGE_READONLY` or `PAGE_READWRITE`. Map read-only or read-write views with
`MapViewOfFile`. Use 64 KiB aligned offsets. A zero view size maps through
the end of the section. Views share the backing pages and stay valid after
the section handle closes. `UnmapViewOfFile` releases a view.

To share the section by name, pass a name to `CreateFileMappingW`. Use
`OpenFileMappingW` in the same process family before the last handle closes.
The broker keeps these names private to the family. A name cannot refer to
both a section and a synchronization object. Each successful named create
or open consumes a section grant and its page-rounded byte extent from the
session budget. File-backed sections require a null name.

To map an ordinary file, open it with read access and use `PAGE_READONLY`
and `FILE_MAP_READ`. Use `PAGE_WRITECOPY` and `FILE_MAP_COPY` for a private
writable view. Writes to a copy-on-write view persist only in that view.
A zero section size uses the file's current length. A
nonzero section size selects a prefix within the file. The section and its
views can outlive the guest file handle.

An inherited disk stdin handle supports these read-only and
copy-on-write mapping modes.

For shared writable file views, open the file with both read and write access
in a writable mount. Use `PAGE_READWRITE` and `FILE_MAP_WRITE`. A nonzero
section size can extend the file. Independent views, including views in
different WANI processes, share the Windows file mapping. File share modes
and byte-range locks still apply. Append-only handles cannot create writable
sections. A read-only section cannot acquire a shared writable view.

Each writable file section charges its complete byte extent against the
session write budget when it is created. The charge covers mapped write
authority and remains consumed after close or unmap. Stores within that extent
do not make broker calls. The maximum file extent and the section capacity
limits also apply. A request rejected by these limits does not extend the file.

`FlushViewOfFile` accepts a range within a single live view. A zero size
selects the remainder of the view. A flush succeeds on an anonymous view
and keeps its shared contents. A read-only file view uses the host's mapped
view flush. The view remains available for flushes after its section handle
closes.

The broker limits file section grants over the session to the
`--handles` count and the `--memory-mib` total, rounded up per section
to the host page size. Closing a section does not return the grant
quota. The worker also charges each mapped view against its VM budget.

## Compile with Zig

Pass a Windows-local path to `zig.exe`, or use `-ZigExecutable zig.exe` when
Zig is on `PATH`. Application compilation was tested with Zig 0.17.1.
The SDK's typed PE adapter build uses Zig 0.16.0. PowerShell uses
`llvm-nm.exe` from Windows WASI SDK 34 to check the application entry point.
The SDK build uses Windows WASI SDK 34 to build the WINE code and guest
adapters. See [Rebuild and relink the library](#rebuild-and-relink-the-library).

```powershell
$compileOptions = @{
    SourceFiles = '.\examples\win32\uppercase.c'
    OutputFile = '.\build\application.wasm'
    WasiSdkDirectory = 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
    ZigExecutable = 'C:\Tools\Zig\zig.exe'
}
.\scripts\compile-win32.ps1 @compileOptions
```

The script uses `zig cc` with `wasm32-wasi` or `wasm64-wasi`. Both widths
use the SDK's Wine CRT headers. The WASI SDK linker links the
application with the matching `wani-win32.a`, exports `wani_main`, and
sets a 64 KiB stack. The resulting module uses the WANI runtime.
Run the resulting `.wasm` with the same `wani.exe run` command as above.

## Initialize from a custom Wasm entry

The SDK exports `wani_initialize_guest` and `wani_guest_arguments` through
`wani-sdk.h`. A custom `wani_main` calls `wani_initialize_guest` on the main
guest thread before it uses Win32 SDK functions. The function initializes
process state, arguments, environment and standard input. It returns the
argument count. `wani_guest_arguments` returns the persistent argument array.
Repeated initialization returns the saved count and preserves process state
and last error. Initialization must finish before secondary threads start.

The default C entry is a separate archive member. It initializes the SDK and
calls standard C `main`. A translator can supply its own `wani_main` and link
the same archive without importing the default C entry.
Pass `-EntryPoint wani_main` to `compile-win32.ps1` to select a custom entry.

On WSL, build the guest SDK with installed Zig and WIDL:

```sh
bash scripts/build-sdk.sh 64
bash scripts/build-sdk.sh 32
```

The default destinations are `$HOME/.local/share/wani/sdk64` and `sdk32`.
The second argument selects another destination. Each SDK contains headers
and `lib/wani-win32.a`. The script uses the pinned WINE source and reviewed
patches. Guest builds run entirely under WSL. Execute modules with the
Windows-local WANI runtime.

## File contract

Paths resolve in the [session mount namespace](namespace.md). The launcher
configures drives, mount points, access and the initial current directory.
`input/` and `output/` are ordinary relative directory names. Both separator
forms work. UTF-16 paths convert to validated UTF-8 at the broker boundary.

The narrow versions of file open, directory creation, path attributes,
directory enumeration, and path resolution use the host's system ANSI code
page. `SetFileApisToOEM` selects the host OEM code page for these functions.
`SetFileApisToANSI` restores ANSI mode. The wide versions accept UTF-16.
`CompareStringOrdinal` compares up to 32,768 UTF-16 units per string.
Explicit lengths include any embedded NULs. A length of −1 selects a
NUL-terminated string.
`CompareStringA` uses Windows locale collation and ANSI code-page selection,
including `LOCALE_USE_CP_ACP`.
Nonnegative lengths count bytes; negative lengths select NUL-terminated
strings. Both input spans share the text service's transfer limit.
`MultiByteToWideChar` and `WideCharToMultiByte` support `CP_ACP`,
`CP_OEMCP`, and `CP_UTF8`. For UTF-8 use zero flags for replacement, or
`MB_ERR_INVALID_CHARS` and `WC_ERR_INVALID_CHARS` to reject malformed input.
ANSI and OEM conversions require zero flags. Pass null default-character
arguments to `WideCharToMultiByte`. Input and output are each limited to
65,535 bytes per conversion. A zero output capacity queries the required size.

Use `GENERIC_READ` with `OPEN_EXISTING` for input and `GENERIC_WRITE` with `CREATE_NEW` for output. Use `FILE_SHARE_READ`, `FILE_ATTRIBUTE_NORMAL`, and null security and template arguments. Each opened file has its own current position. Synchronous reads translate NT EOF to a successful zero-byte result. Large reads and writes are split into bounded broker transfers. A failed large write can leave data already written by earlier transfers. Output publication is not transactional.

Use `GENERIC_READ | GENERIC_WRITE` with `CREATE_NEW` to read and write a
new output file through the same handle. Creation fails if the name exists.
In a writable mount, `OPEN_EXISTING` opens an existing file and `OPEN_ALWAYS`
opens or creates one. With write access, `CREATE_ALWAYS` creates or truncates,
and `TRUNCATE_EXISTING` truncates an existing file. The latter two truncate
the securely opened file after validation. For an existing file, the two
always modes succeed and set last error to `ERROR_ALREADY_EXISTS`.
File creation supports the read-only, hidden, system, archive, and temporary
attributes.

For writable files in writable mounts, share flags can include `FILE_SHARE_WRITE` and
`FILE_SHARE_DELETE`. The requested bits apply to writable opens as well as
read opens. Sharing permits another open; it does not grant access.
Independent writable handles have independent positions and range-lock
ownership. Use byte-range locks to coordinate concurrent access.

Use `FILE_APPEND_DATA` with `CREATE_NEW` to create an append-only output.
Add `GENERIC_READ` to read the same file. Writes append at EOF even after
seeking, and consume the session write budget. `SetEndOfFile` requires a
full write handle.

Ordinary files support `FILE_FLAG_WRITE_THROUGH`, `FILE_FLAG_SEQUENTIAL_SCAN`,
and `FILE_FLAG_RANDOM_ACCESS` on creation, open, and reopen. The broker passes
these flags to the host open. A request with `FILE_FLAG_OPEN_REPARSE_POINT`
still rejects reparse points under the directory mounts.

`CopyFileW/A`, `CopyFileExW/A`, and `CopyFile2` copy an ordinary file to
a writable mount. They copy the file data, basic timestamps, and the
supported attributes. The narrow paths use the selected ANSI or OEM code page.
Copies without progress or cancellation use `NtCopyFileChunk` to move data
between the authorized handles in the broker.
`CopyFileExW/A` and `CopyFile2` accept zero flags or `COPY_FILE_FAIL_IF_EXISTS`
and can report synchronous progress for the default stream. Progress is
reported at stream boundaries or at whole transfers of up to 64 KiB.
A callback can continue, suppress later callbacks, stop and retain the output,
or cancel and mark the new output for deletion. `CopyFile2` also accepts pause
as a stop with `ERROR_REQUEST_PAUSED`. The optional cancellation flag is
checked before opening the output and after transfers. Cancellation reports
`ERROR_REQUEST_ABORTED` when cleanup succeeds. Set `COPY_FILE_FAIL_IF_EXISTS`
or pass true to the `CopyFile` fail-if-exists argument to preserve an existing output.
An I/O failure can leave partial output from earlier successful transfers.

For revocable deletion, add `DELETE` to the desired access when creating a
new output file. Use `SetFileInformationByHandle(FileDispositionInfo)` to
mark it for removal at final close or to clear the mark. With
`FileDispositionInfoEx`, use the delete flag or zero for the same operations.
Combine delete and POSIX semantics to free the name when the marked handle
and its duplicates close. Independently opened handles can still access the
original file with their existing rights.

Use `MoveFileW/A` or `MoveFileExW/A` to rename a file or directory within the
same writable mount. For a file move, `MOVEFILE_REPLACE_EXISTING` permits an existing
destination. An open handle with `DELETE` access can also use
`SetFileInformationByHandle(FileRenameInfo)` with `ReplaceIfExists`, or
`FileRenameInfoEx` with zero flags or `FILE_RENAME_REPLACE_IF_EXISTS`.
Supply a counted DOS path and a null root-directory handle. The destination
parent must exist. Open handles and their duplicates remain usable after a move.
`DeleteFileW/A` and `RemoveDirectoryW/A` remove a file in a writable mount or empty directory by path.

Use `FILE_FLAG_DELETE_ON_CLOSE` with `CREATE_NEW` to create a disposable
output file. Use zero sharing for an exclusive handle, and
`FILE_ATTRIBUTE_TEMPORARY` to set the temporary attribute. The host removes
the file when it closes the last handle to that open file, including during
session cleanup.

`GetTempPathW/A` and `GetTempPath2W/A` use the first nonempty value of
`TMP`, `TEMP`, and `USERPROFILE` in the guest environment. The fallback is
the current guest directory. Querying a path grants no file access.
`GetTempFileNameW/A` with zero as the unique value creates an empty output
file. Use a nonzero unique value to obtain a candidate name, then use
`CREATE_NEW` with `FILE_FLAG_DELETE_ON_CLOSE` when the application needs to
write a disposable file.

Use `DuplicateHandle` with `DUPLICATE_SAME_ACCESS` to duplicate an open file
or directory. Use `GetCurrentProcess()` or a handle with `PROCESS_DUP_HANDLE`
for each process argument. Both handles share the file position or directory
cursor. Each counts toward the handle limit and can close independently.
`DUPLICATE_CLOSE_SOURCE` also closes the source unless it has close
protection. Target authorization or allocation failure still closes an
unprotected source once the call has validated the source process and handle.
Pass a null target process to close without making a copy.

Use `GetCurrentProcess()` as the source handle to obtain a regular handle to
the current guest process. Pass `DUPLICATE_SAME_ACCESS` to retain its guest
rights or specify a subset with an explicit access mask.

`CompareObjectHandles` returns `TRUE` for duplicates of the same open file
or directory and for handles to the same guest process. Independent opens
of the same file return `FALSE` with `ERROR_NOT_SAME_OBJECT`. A closed or
invalid handle returns `FALSE` with `ERROR_INVALID_HANDLE`.

`ReOpenFile` opens the same ordinary file with its own position, initially
zero. Use `GENERIC_READ` on files in read-only mounts or on files in writable mounts when the supplied
handle already has data-read access. For metadata, use zero desired access
under a configured mount. Supply sharing flags compatible with the other opens.
`GetHandleInformation` and `SetHandleInformation` support inheritance and
close protection on file, directory, and available standard stream handles.
Child creation copies selected inheritable file, directory, stream and mutant grants.
Inherited file handles share position and lock state with their parent handles.
An explicit handle list restricts inheritance. Section and debug objects
require shared broker object support before inheritance.

Use zero desired access and `OPEN_EXISTING` to open an existing file under
a configured mount for metadata queries. The handle permits metadata queries only.
For existing ordinary files, read and metadata opens accept any combination
of `FILE_SHARE_READ`, `FILE_SHARE_WRITE`, and `FILE_SHARE_DELETE`.

Add `FILE_FLAG_BACKUP_SEMANTICS` to open a directory for metadata. Use zero
desired access or `FILE_READ_ATTRIBUTES`. Both mount roots and nested
directories support this mode. The same open can query an ordinary file
when the path has no trailing separator. Directory enumeration requires
`FILE_LIST_DIRECTORY`.

`CancelIo` cancels pending requests from the calling thread. `CancelIoEx`
can match one `OVERLAPPED` or all requests on the open object. It returns
`ERROR_NOT_FOUND` if no request matches. A canceled operation reports
`ERROR_OPERATION_ABORTED`. Check the byte count for partial transfers.

`GetCurrentDirectoryW` returns the current guest directory. It starts at
`C:\`, or the directory selected by `--cwd`. Use `SetCurrentDirectoryW` to select an existing directory under a configured
mount. Unqualified paths and paths beginning with `./` resolve against that
directory. A leading single separator uses the current drive's root. Relative names retain their normal current-directory meaning. Dot components
are resolved before selecting a mount. The broker resolves and authorizes each operation. Drive-relative
forms such as `C:file` and UNC paths are unsupported. A path cannot climb above its drive root or outside
a directory-handle-relative lookup root.

`GetFullPathNameW` computes an absolute guest path without opening a file.
It normalizes separators and dot components within the selected guest drive.
If the buffer is too small, it returns the normalized length including the
terminating NUL.
File operations authorize the resulting path when it is used. `CreateFile2`
with null extended parameters supports the same file access modes as
`CreateFileW`.

`CreateDirectoryW` with null security attributes creates a directory under
`output/`. Create parents first. An occupied target name causes the call to fail.

On a synchronous ordinary file, set `OVERLAPPED.Offset` and `OffsetHigh` for
an explicit-offset `ReadFile` or `WriteFile`. Leave `hEvent` null. The
operation completes before returning and fills the status and byte count
for `GetOverlappedResult` and `GetOverlappedResultEx`. A successful nonempty
transfer moves the file position to the end of the transferred data. At EOF,
`ReadFile` with `OVERLAPPED` returns `FALSE` and `ERROR_HANDLE_EOF`.
Waiting on a live synchronous file or directory handle returns `WAIT_OBJECT_0`.

For asynchronous file, device and named pipe I/O, use `FILE_FLAG_OVERLAPPED`
and a separate `OVERLAPPED` for each request. Set the file offset before
submission. An explicit offset leaves the current position unchanged.
Keep the record and all buffers valid until completion. `ReadFile`,
`WriteFile`, `DeviceIoControl` for device requests and `TransactNamedPipe`
report `ERROR_IO_PENDING` for accepted asynchronous requests. Disk transfers
can run concurrently. Each request retains its own buffer and offset. The
host uses a native IOCP even when the guest selects event or APC delivery.
Select one of these completion methods.

- Supply an event and call `GetOverlappedResult` or `GetOverlappedResultEx`.
- Bind the handle with `CreateIoCompletionPort` and dequeue packets with
  `GetQueuedCompletionStatus` or `GetQueuedCompletionStatusEx`. Bit zero
  of `hEvent` suppresses the packet for that operation.
- Use `ReadFileEx` or `WriteFileEx` on an unassociated handle. Enter an
  alertable wait on the issuing thread to run the completion routine.

See [asynchronous I/O](nt-coverage.md#asynchronous-io-subsystem) for queue
limits, thread pool registration and PE address widths. The broker enforces
mount grants, transfer limits and write budgets for both I/O modes.

Use `LockFile` to try an exclusive byte-range lock and `UnlockFile` to release
its exact offset and length. `LockFileEx` accepts `LOCKFILE_FAIL_IMMEDIATELY`
and optional `LOCKFILE_EXCLUSIVE_LOCK`. Supply a null event for the `Ex`
calls. Locks require an ordinary file handle with read or write authority.
They affect other opens of the same backing file, including host opens.
Duplicate handles share locks and final close releases them.

Use `CreateFileW` to open `NUL`, `CONIN$` or `CONOUT$`. Console aliases
require a live console stream. Open a drive as `\\.\C:` to query its disk
geometry, length, write policy, device number and storage properties.
A mounted file selects its backing mount for capacity and write policy.
See [device protocols](nt-coverage.md#device-protocols) for control codes,
console messages, random requests and file identity queries.

Use `WaitNamedPipeW` to wait for a listening server. Use
`GetNamedPipeClientProcessId` and `GetNamedPipeServerProcessId` to identify
the peers. Set `PIPE_READMODE_MESSAGE` before a transaction on a duplex
message pipe. Keep both buffers valid until the reply or cancellation.

Use synchronous `DeviceIoControl` on a writable file created under `output/`
for these filesystem controls:

- `FSCTL_SET_SPARSE` changes sparse allocation if the volume supports it.
  Pass an empty input or set `FILE_SET_SPARSE_BUFFER.SetSparse` to true to
  enable it. Set it to false to clear it. Clearing a sparse file consumes
  its logical length from the write budget and preserves its size and position.
- `FSCTL_SET_ZERO_DATA` uses `FILE_ZERO_DATA_INFORMATION` to zero the byte
  interval from `FileOffset` to `BeyondFinalZero`, excluding the end.
  The broker clips the interval at EOF and charges the affected bytes to
  the write budget before dispatch. EOF and the file position stay the same.

Pass a null output buffer and zero output size.
See `FILE_SUPPORTS_SPARSE_FILES` in the volume flags before marking a file
sparse.

`DeviceIoControl(FSCTL_GET_COMPRESSION)` returns the compression format as a
`USHORT` on a granted file or directory handle. Pass no input.

Use `DeviceIoControl(FSCTL_QUERY_ALLOCATED_RANGES)` on an ordinary file opened
with read access. Pass a `FILE_ALLOCATED_RANGE_BUFFER` with the starting
offset and length and an output buffer for records of the same type.
A complete query succeeds, including a query with zero
reported bytes in a hole. If the output holds only some records, the call
reports `ERROR_MORE_DATA` and the bytes of the complete records it returned.
Continue at the end of the last range. A buffer that cannot hold the first
record returns `ERROR_INSUFFICIENT_BUFFER` if the interval has allocated
bytes. The SDK returns at most 64 KiB of records per call. Use the reported
ranges with file reads and writes to copy allocated data to a sparse output,
then set the output length to match the source.

For these controls, pass a null overlapped pointer or an `OVERLAPPED`
record with a null `hEvent`. The control completes before the call returns.

## Rebuild and relink the library

The checkout contains Wine in `third_party/wine`, the patches in `patches/wine`, and the adapters in `guest`. The default build places headers and libraries under `build/win32/sdk` and `build/win64/sdk`. For another build directory, pass the matching SDK path with `-SdkDirectory`.

```powershell
.\scripts\build-win32.ps1 -WineDirectory "$PWD\third_party\wine" -WasiSdkDirectory C:\Tools\wasi-sdk-34.0-x86_64-windows -OutputDirectory "$PWD\build\win32"
.\scripts\compile-win32.ps1 -SourceFiles .\examples\win32\uppercase.c -OutputFile .\build\relinked.wasm -WasiSdkDirectory C:\Tools\wasi-sdk-34.0-x86_64-windows
```

The build copies Wine sources and headers into its output tree with their
upstream paths and applies the patches with Git. To test a change, edit the
patch or guest adapter, rebuild, and relink. See [Wine compilation](nt-coverage.md#wine-compilation).

## File metadata and positioning

`SetFileAttributesW` opens a metadata write handle within a writable mount.
It can set or clear read-only, hidden, system, archive and temporary file
attributes without granting file data access. Read-only mounts reject these
changes. Directory attributes use the same authority check.

The SDK also supports `GetFileSizeEx`, `GetFileType`, `GetFileTime`,
`GetFileInformationByHandle` and `GetFileInformationByHandleEx` for basic, standard, file name, attribute-tag, file ID,
alignment, and compression information,
`GetFileAttributesW` and `GetFileAttributesExW` for files and directories under
a configured mount, `SetFilePointerEx`, `SetEndOfFile`, and `FlushFileBuffers`.
`SetFileTime` sets creation, access, and write times on a
newly created output file while its writable handle is open. Pass an all-ones
`FILETIME` to suppress automatic access or write time updates on that open
file. Duplicate handles share the setting. These calls run the
original WINE implementations. Seeking and
resizing are restricted to ordinary file handles; files in read-only mounts remain read-only.
`SetFileInformationByHandle` accepts `FileEndOfFileInfo` and
`FileBasicInfo` on writable files in writable mounts. A single `FileBasicInfo` update
can set timestamps and the read-only, hidden, system, archive, or temporary
bits. Set `FILE_ATTRIBUTE_NORMAL` alone to clear those bits.
`FileAllocationInfo` reserves storage beyond EOF without extending the file.
The filesystem can truncate data when the allocation shrinks. Allocation
growth uses the session write budget.

`SetFileInformationByHandle(FileIoPriorityHintInfo)` accepts very low, low,
or normal priority for a live file or directory. The setting belongs to the
open object and applies to its duplicate handles. The guest stores the hint
without changing the host's I/O scheduling.

See [NT API coverage](nt-coverage.md) for the implemented NT APIs and
information-class, path, and quota limits.

`FileNameInfo` reports the spelling used to open the file, relative to the
guest drive root. It starts with a backslash and omits the drive letter.
`FileStreamInfo` reports the size and allocation size of the default
`::$DATA` stream on an open file. Direct NT queries on a directory return an
empty list. The guest namespace excludes named streams.

Guest files and directories appear on local disks. A remote protocol query
with `GetFileInformationByHandleEx(FileRemoteProtocolInfo)` returns
`ERROR_INVALID_PARAMETER`. The guest hides extended attributes, so
`FileEaInformation` reports zero bytes.

`GetFileInformationByName` queries a file or directory under a configured mount
without a guest handle. Use `FileStatByNameInfo`, `FileStatBasicByNameInfo`,
or `FileCaseSensitiveByNameInfo`. Include `winternl.h` for the stat record
types. WANI rejects the LX stat information class.
`GetFileInformationByHandleEx(FileCaseSensitiveInfo)` returns the directory
case-sensitivity flag from an open handle. These queries require a buffer
at least as large as the selected record. A short buffer returns
`ERROR_BAD_LENGTH` for `GetFileInformationByName`. Availability depends
on support for the corresponding NT query on the host filesystem.

`GetCompressedFileSizeW/A` returns the stored size for a path under a configured
mount. On NTFS a sparse file can have a smaller stored size than the logical
size reported by `GetFileSizeEx`. Use the optional high word for files larger
than 4 GiB. If the low word is `INVALID_FILE_SIZE`, check `GetLastError()`.
The call preserves the high word on failure and consumes no session handle.

`GetVolumeInformationByHandleW` reports `WANI` as both the volume label and
the filesystem name. The backing volume supplies the serial number and maximum
component length. The guest reports case-preserved names and Unicode on disk.
It also reports sparse-file support and read-only status when the backing
volume has those features. WANI mount permissions and quotas govern file access and writes.
`GetVolumeInformationW` and `GetVolumeInformationA` accept the guest drive
roots of configured guest drives.
A null root selects the current guest drive.
`GetDriveTypeW/A` returns `DRIVE_FIXED` for an accessible guest drive root
and accepts bare drive letters such as `I:`. A null root selects the current
guest drive. An unavailable root returns `DRIVE_NO_ROOT_DIR`.
`QueryDosDeviceW` lists the configured drive aliases. A single alias maps to
`\??\Volume{GUID}` for that drive. Numbered NT volumes require an explicit
`--mount '\Device\HarddiskVolumeN' HOST` and have no implicit drive alias.
The list has a final
double NUL. The [mount namespace](namespace.md) defines path resolution.

`GetVolumePathNameW/A` returns the corresponding guest drive root. Relative
paths use the current guest directory.
The call resolves the drive from the guest path, including a missing child. A DOS
prefix `\\?\` or `\\.\` on an absolute drive path is preserved. A buffer
with room for all characters except the trailing backslash returns the root
without that backslash. Host mount points are outside the guest namespace.

`GetFinalPathNameByHandleW/A` can return a guest-qualified DOS path, a guest
NT device path with `VOLUME_NAME_NT`, or a path relative to its guest volume
with a leading backslash. Use
`FILE_NAME_OPENED` for the spelling tracked by the handle. The default
normalizes the path to the backing filesystem spelling within the mount.
Use the resulting `\\?\X:\` for a configured drive X path with `CreateFileW` to
reopen a granted file.
Use an NT device path with `NtOpenFile` to reopen a granted file through
the same access policy. `GetFileInformationByHandleEx(FileNormalizedNameInfo)`
returns the normalized relative name in a counted `FILE_NAME_INFO` record.

Each visible drive has a virtual volume GUID. Use
`GetVolumeNameForVolumeMountPointW` at the drive root or request
`VOLUME_NAME_GUID` from `GetFinalPathNameByHandleW`. Use
`FindFirstVolumeW`, `FindNextVolumeW` and `FindVolumeClose` to enumerate
volumes. `GetVolumePathNamesForVolumeNameW` returns the drive root.
The GUID path resolves under the same mount rules.

`GetDiskFreeSpaceW/A` and `GetDiskFreeSpaceExW/A` accept directories under
a configured mount. They report available space and capacity on the backing volume.
`GetDiskFreeSpaceExW/A` returns separate caller-available and volume-free
byte counts.
`GetDiskSpaceInformationW/A` reports total and available allocation units for
both the volume and the caller. The guest reports one allocation pool. Used
units equal volume total minus volume available, and available committed units
equal volume available. The storage pool and reserve fields are zero.
`GetFileInformationByHandleEx(FileStorageInfo)` returns sector sizes, storage
flags, and alignment offsets from the backing volume of an open file or directory.
Use the session's write budget to determine how much the guest may write.

The build requires WIDL to generate headers from the pinned WINE IDL sources.
It compiles the complete `kernelbase/file.c`, `kernelbase/volume.c`,
`kernelbase/memory.c`, `kernelbase/process.c`, `kernelbase/sync.c`, and
`bcryptprimitives/main.c` translation units. The linker discards unused
functions and reports unresolved dependencies in retained code.

## System random numbers

Include `bcrypt.h` and call `BCryptGenRandom` with a null algorithm handle and
`BCRYPT_USE_SYSTEM_PREFERRED_RNG`, or use `BCRYPT_RNG_ALG_HANDLE` with zero
flags. Include `ntsecapi.h` for `RtlGenRandom`. Wine's `ProcessPrng` is also
available with the declaration `BOOL WINAPI ProcessPrng(BYTE*, SIZE_T)`.
These calls use the broker's system RNG and split long requests into chunks.
If a later chunk fails, discard the entire result. The earlier chunks can
already contain data. Custom and named algorithm handles are outside this
contract.

## Discover files in read-only mounts

`FindFirstFileW`, `FindFirstFileExW`, `FindNextFileW`, and `FindClose` enumerate
existing directories under a configured mount. `CreateFileW` can open a directory with
`FILE_LIST_DIRECTORY`, `OPEN_EXISTING`, and `FILE_FLAG_BACKUP_SEMANTICS`.
`GetFileInformationByHandleEx` supports the full, ID-both, and ID-extended
directory query classes and their restart variants on these handles.
Direct NT callers can use `NtQueryDirectoryFileEx` with `SL_NO_CURSOR_UPDATE`
to query without advancing a directory cursor. The host NT kernel provides
wildcard matching and cursor semantics. See [directory enumeration](directory-enumeration.md)
for the scanner example, record classes, limits, and native comparison tests.
The file semantics patch adapts Wine search cleanup for Wasm.

## Clocks and delays

`GetSystemTimeAsFileTime` and `GetSystemTimePreciseAsFileTime` return UTC.
`QueryPerformanceCounter` and `QueryPerformanceFrequency` provide a
monotonic counter and its tick rate for measuring elapsed time.
`GetTickCount64` reports whole milliseconds since host boot. `GetTickCount`
returns the low 32 bits. `QueryInterruptTime` and
`QueryInterruptTimePrecise` both report the host's precise interrupt time in
100 ns units, including time spent in system sleep.
`QueryUnbiasedInterruptTime` and `QueryUnbiasedInterruptTimePrecise` report
active uptime in 100 ns units, excluding time spent in system sleep.
`GetSystemTime` returns UTC calendar fields. `FileTimeToSystemTime` and
`SystemTimeToFileTime` convert between UTC calendar fields and file timestamps
with millisecond precision.
`GetLocalTime` returns local calendar fields. `FileTimeToLocalFileTime` and
`LocalFileTimeToFileTime` use the host's current UTC offset.
`GetTimeZoneInformation` reports the host's current standard and daylight
rules, their localized names, and the active rule. The dynamic query
`GetDynamicTimeZoneInformation` also reports the Windows time zone key and
the dynamic daylight-disable flag.
`SystemTimeToTzSpecificLocalTime` and `TzSpecificLocalTimeToSystemTime`
use the current zone when passed null or use the rules in a supplied
`TIME_ZONE_INFORMATION` record. Their `Ex` variants use the date's applicable
dynamic rule for the current zone or a supplied Windows time zone key. The
backing host resolves ambiguous and skipped local times. Output stays
unchanged on failure.

`EnumDynamicTimeZoneInformation` uses a zero-based index into the host's
catalog and returns `ERROR_NO_MORE_ITEMS` at the end. Pass a catalog entry to
`GetTimeZoneInformationForYear` to read its rules for a particular year.
Pass null to select the current zone. Use
`GetDynamicTimeZoneInformationEffectiveYears` to read the entry's first and
last years with recorded dynamic rules. Catalog queries preserve output
buffers on failure.
`Sleep` and `SleepEx` suspend guest execution for the requested time.
`INFINITE` waits until the session deadline. An alertable `SleepEx` dispatches queued user APCs and returns `WAIT_IO_COMPLETION`.

## Process and private heaps

`GetCurrentProcessId` returns the guest's process identifier.
`GetProcessId`, `GetExitCodeProcess`, `GetProcessHandleCount`, `GetProcessTimes`,
and `QueryProcessCycleTime`
accept the pseudohandle from `GetCurrentProcess()` or a guest process handle
with query access. The handle count includes open files, directories, DOS
device objects, process handles, and available standard streams.
Process CPU time and accumulated cycles include worker startup and guest
execution.

`GetPriorityClass`, `SetPriorityClass`, `GetProcessPriorityBoost`, and
`SetProcessPriorityBoost` read or update the guest process settings. Use
`SetProcessInformation(ProcessMemoryPriority)` to set a guest page priority
from 1 through 5. These values are guest-local. The runtime retains control
of host scheduling and page priority. `IsProcessInJob` with a null job handle
reports that the guest is outside a guest job.

`GetProcessIoCounters` reports the guest's file and standard-stream read and
write counts and transferred bytes. One read or write counts once even when
it spans multiple broker transfers. `GetProcessAffinityMask` returns process
and system masks of 1, which identify the single guest processor.
`GetCurrentProcessorNumber` and `GetCurrentProcessorNumberEx` report that
processor as number 0 in group 0.

`GetProcessWorkingSetSizeEx` and `SetProcessWorkingSetSizeEx` return `FALSE`
with `ERROR_NOT_SUPPORTED`. The runtime sets its guest mapping quota at
startup. The getter preserves the output arguments on failure.

`GetSystemTimes` reports the worker's accumulated kernel and user time for the
guest CPU and returns zero idle time. `QueryIdleProcessorCycleTime` and
`QueryIdleProcessorCycleTimeEx` report one zero-valued 64-bit idle count. Use
group 0 for the extended call. For `QueryIdleProcessorCycleTime`, pass a null
buffer and a zero byte count to query the required size. A short non-null
buffer returns `ERROR_INSUFFICIENT_BUFFER` and the required size. For the
extended call, pass a zero byte count to query the buffer size.

`GetProcessHeap` provides the default heap. `HeapCreate` creates a private
heap. Use a zero maximum for a growing heap or a nonzero maximum for fixed
capacity. The guest reserves the fixed capacity at creation. Block headers
and alignment consume part of that capacity. `HeapDestroy` returns a private
heap's storage to the guest allocator and invalidates its outstanding allocations.

Use `HeapAlloc`, `HeapReAlloc`, `HeapSize`, and `HeapFree` with the heap that
owns the allocation. Allocation supports `HEAP_ZERO_MEMORY`. Reallocation
also accepts `HEAP_REALLOC_IN_PLACE_ONLY` and preserves the original
allocation on failure. The allocator accepts `HEAP_NO_SERIALIZE` and always
takes the guest heap lock. Heap arenas share the guest commitment quota with
the module and virtual allocations.

Shrinking a heap allocation returns its unused tail to the allocator. A later
growth can use an adjacent free block without moving the allocation. In wasm64,
free and shrink operations can return unused backing pages to the VM manager.
The allocator batches reclamation, keeps bounded caches, preserves private heap capacity, and
recommits pages before reuse. wasm32 reuses free storage within standard linear
memory. See [heap reclamation](heap-reclamation.md) for the policy and measurements.

`GetProcessHeaps` lists the default heap and live private heaps. It returns
the total count and fills as many entries as fit in the array. `HeapValidate` checks
the guest allocator's block records and can check ownership of one allocation.
`HeapQueryInformation` accepts `HeapCompatibilityInformation` and reports
the standard heap mode.

`GetSystemInfo` reports one logical processor, 4 KiB host pages, and 64 KiB
allocation granularity. The processor architecture is
`PROCESSOR_ARCHITECTURE_UNKNOWN` for WASM. `GlobalMemoryStatusEx` reports the
session's commitment quota and remaining budget. A freed heap block remains
committed in its arena. Wine can cache a memory status reading for up to one
second.

Processor topology queries from `GetLogicalProcessorInformation`,
`GetLogicalProcessorInformationEx`, and `GetSystemCpuSetInformation`
describe one guest CPU in processor group 0. `GetNumaHighestNodeNumber` and
`GetNumaNodeProcessorMaskEx` describe NUMA node 0 with processor mask 1.

## Virtual memory

The following native virtual memory contract applies to wasm64. wasm32
supports automatic read-write allocation with `MEM_RESERVE | MEM_COMMIT`,
release for reuse, query and checked copies. Protection, decommit, separate
reservation/commitment, fixed placement, reset and page locking are unsupported.
Release preserves linear memory length and accessibility. See
[execution modes](execution-modes.md) for accounting and stack behavior.

Use `VirtualAlloc` with `MEM_RESERVE` to reserve a region in the guest address
space. A null address selects a free region. Pass `PAGE_NOACCESS` or
`PAGE_READWRITE` for the reservation. Commit all or part of the region with
`MEM_COMMIT` and `PAGE_READWRITE`, or reserve and commit in one call.
Reservation bases use 64 KiB granularity. Commit, decommit, and protection
operate on 4 KiB pages. `VirtualProtect` changes guest page access. Native
private allocations also accept `PAGE_EXECUTE`, `PAGE_EXECUTE_READ` and
`PAGE_EXECUTE_READWRITE` as logical permissions for translated code. Physical
Windows pages remain nonexecutable; query returns the logical permission.
`VirtualAllocEx` and `VirtualFreeEx` accept
`GetCurrentProcess()` or a guest process handle with `PROCESS_VM_OPERATION`.
`VirtualAlloc2` accepts the same handles and a null process handle. Pass a
null extended-parameter array and a zero count.

`VirtualQuery` and `VirtualQueryEx` report reserved, committed, and released
pages. Use `MEM_DECOMMIT` with `VirtualFree` or `VirtualFreeEx` to return a
range to the reserved state. Commit it again to get zeroed pages. To release
the whole reservation, pass its original base, zero size, and `MEM_RELEASE`.
Release restores the address reservation as a placeholder for later virtual
allocations. Decommit and release return committed bytes to the quota.

`VirtualQueryEx` and `QueryVirtualMemoryInformation` accept the current process
pseudohandle or a guest handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
Use `QueryVirtualMemoryInformation(MemoryRegionInfo)` to get the base and
size of the entire reservation, its original protection, and total committed
bytes across all its pages. Pass a buffer at least as large as
`WIN32_MEMORY_REGION_INFORMATION`. The Win32 result sets the `Private` flag.

Use `NtQueryVirtualMemory` to query a registered PE image, a mapped
filename, guest page attributes or an image extension. The record uses
the PE caller's pointer width. See the [NT memory query classes](nt-coverage.md#guest-virtual-memory)
for the guest interpretation of these fields.

Use `VirtualLock` and `VirtualUnlock` on committed, readable guest memory.
The operation covers every page touched by the supplied range and uses the
worker's working-set quota. Locks are page-based. A single unlock can release
a page locked more than once. Unlocking an unlocked page returns
`ERROR_NOT_LOCKED`.

`ReadProcessMemory` and `WriteProcessMemory` copy between ranges in the
current guest process. Use the process pseudohandle or a guest process handle
with `PROCESS_VM_READ` for reads. For writes through a regular handle, use
`PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE`.
An inaccessible source returns `ERROR_PARTIAL_COPY` and reports zero bytes.
If the destination becomes inaccessible partway through the range, the
operation copies and reports the writable prefix before returning the same
error. Guard pages keep their protection during both operations.
`FlushInstructionCache` checks the process handle
and succeeds. The AOT runtime keeps executable code outside guest mappings.

`PrefetchVirtualMemory` accepts a nonempty range list and flags 0 or 1.
Use a current-process handle with `PROCESS_VM_OPERATION` or its pseudohandle.
The worker validates the range list and treats prefetch as advisory.
`DiscardVirtualMemory` accepts a nonempty, page-aligned subrange of one
committed allocation. The kernel can discard its contents while keeping
commit state and protection. `VirtualAlloc` with `MEM_RESET` also accepts
reserved pages within the allocation and preserves their state.
[NT virtual memory contract](nt-coverage.md#guest-virtual-memory)

`WaitOnAddress` compares a naturally aligned 1-, 2-, 4-, or 8-byte word.
It succeeds immediately if the values differ, and reports `ERROR_TIMEOUT`
when the wait expires. `WakeByAddressSingle` and `WakeByAddressAll` signal
waiters in the guest process.
