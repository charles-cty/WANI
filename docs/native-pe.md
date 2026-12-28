# Native x64 PE execution

`wani run-pe application.exe` runs an existing Windows x64 PE image in an
LPAC worker. The loader retains the application's x64 instruction bytes.
It maps sections, applies PE relocations and binds imports to Wine/WANI
implementations. Build WANI with `WANI_NATIVE_SDK` to produce this worker.
See the [native SDK build instructions](native-sdk.md#build).

Keep application DLLs in a mounted guest directory. For example, put the EXE
and its DLLs in `app`, and create `app/output` and `output` before this call:

```powershell
.\build\wani.exe run-pe .\app\application.exe --mount-ro 'C:\' "$PWD\app" --mount 'C:\output' "$PWD\output" --cwd 'C:\' --memory-mib 64
```

The broker reads the explicitly selected main image and sends its bytes to
`wani-worker-pe.exe`. The worker reads dependencies through the guest file
API under the mounts. The same broker checks file access, handles and write
budgets. The worker retains the existing LPAC, Job and session deadline.
Use `--host-memory-mib` to limit the complete process. `--memory-mib` covers
PAL memory, mapped images and static TLS storage. Native execution defaults to
64 MiB.
Wasm fuel, AOT cache and translation options require `run`. Worker limits
also apply to native child processes.

## Command processor input

Standard input, output and error are inherited by default. From
`cmd.exe`, run:

```bat
.\build\wani.exe run-pe %comspec% --mount-ro C:\ C:\My\Temp --timeout-ms 3600000 -- /d
```

Input can come from the keyboard, a redirected file or a pipe. Use `--no-stdin`,
`--no-stdout` or `--no-stderr` to disable an inherited stream. With input disabled,
the command processor exits when it tries to read its next command.
`/d` disables command processor AutoRun commands.
The example sets a one-hour session limit; the default limit is 30 seconds.
The mount exposes `C:\My\Temp` as the guest's read-only `C:\` directory.

## Module resolution

The loader has a guest module table. Windows loads the worker and its host
dependencies before guest execution. Guest import resolution uses the WANI
table, including for explicit `ntdll.dll` imports and paths.

The worker loads real Wine PE DLLs from the `wine` directory next to the
worker executable. Packaged modules take priority over application copies,
including explicit system-directory paths. Other DLLs are read through the
guest file API under the application's mounts.

Wine's build system generates each DLL's real export table from its `.spec`.
The loader resolves function exports, data exports, ordinals and forwarding
from those PE tables. API-set resolution reads the `.apiset` section of the
packaged `apisetschema.dll`. There is no generated WANI export catalog.

`ntdll.dll` contains Wine RTL code and the WANI NT adapter. Its PAL imports
bind to the private `wani-pal.dll` already loaded by Windows. Guest imports
never fall back to host Windows system DLLs. The loader reports a missing PE
export with its module and name. The package and PAL must have matching build
identities.

Delay imports retain their module-provided helper and IAT thunks. Optional
DLLs are loaded when the application calls a delayed entry. DLLs and API sets
outside the package need a mounted implementation that fits the NT contract.
Search through `PATH`, side-by-side selection and native DLL overrides require
further work.

## MUI resources

For a loaded PE with a language-neutral `MUI` configuration resource, resource
lookup selects the resource types assigned to language files. An explicit
language selects its locale directory. A neutral request uses the thread,
process, user and system UI language list, then the fallback language recorded
in the main image. The selected file is `<image-directory>/<language>/<image-name>.mui`.
Other resource types continue to use the main image.

The reader checks the satellite's PE bounds, MUI metadata, language and resource
association checksum. The servicing checksum may differ, as on Windows.
It reads the file as data and keeps resource pointers
valid for the loaded image's lifetime. It does not initialize the satellite.
Missing or invalid satellites leave the main-image resource lookup available.
`FindResourceExW`, `LoadResource`, `LoadStringW` and `FormatMessageW` use this
resource path. Merged resource-type enumeration and alternate MUI deployment
paths remain outside the current contract.

Satellite reads use the guest file API and require a mount. Selecting the main
EXE does not grant access to its MUI files. To use the host command processor's
installed resources, add this nested read-only mount. The mount table provides
`C:\Windows` without creating a directory in `C:\My\Temp`:

```bat
.\build\wani.exe run-pe %comspec% --mount-ro C:\ C:\My\Temp --mount-ro C:\Windows C:\Windows --timeout-ms 3600000 -- /d
```

The image and its MUI files must be from the same Windows installation.

## Execution support

The loader supports PE32+ x64 images, `DIR64` relocations, imports by name
and available ordinal, forwarded exports, delay imports,
section page permissions and x64 function-table registration. It rejects
PE32, managed images, invalid headers and unsupported relocations.
Images with a failed load remain unavailable for the session.

Static TLS templates and callbacks run for the primary and secondary
threads. DLL process attach follows dependency order. Thread attach and
detach follow initialization order and its reverse. Returning from the EXE
entry, or calling the supported process-exit API, sends process detach.
Modules remain pinned until process exit; `FreeLibrary` and `LdrUnloadDll`
validate their handles. Loading a new static TLS module while secondary
threads run is rejected.

The execution target installs a guest view in the real x64 TEB while guest
code runs. Inline `GS` accesses and Wine calls share the guest PEB, process
and thread IDs, LastError, static TLS vector and dynamic TLS slots. The TLS
vector retains the worker's own static TLS entry. PAL calls, loader calls
and native thread services restore the host TEB view before using Windows
runtime services, and restore the guest view on return.

The native package builds complete Wine CRT modules with their own process
and thread state. DLL entry points initialize each CRT before application PE
entry. Thread notifications run with the guest TEB and static TLS active.
WANI's internal bootstrap CRT remains private to the NT adapter.

Native C SEH uses x64 function tables and a native register-context adapter.
Native `setjmp` and `longjmp` save and restore the x64 register state.
The UCRT bindings include `__intrinsic_setjmp` and `__intrinsic_setjmpex`.
Frame-aware jumps run C SEH `finally` handlers through the native unwinder.
Wine supplies C++ exception code in its CRT DLLs. Its behavior and additional
external callback ABIs require separate acceptance checks. Win32u calls raise
STATUS_NOT_IMPLEMENTED because GUI services have no PAL implementation.
Native process creation uses the common broker
process service and starts PE children in an LPAC worker. Programs that issue
direct system calls are outside this execution contract. The LPAC process boundary remains the security
boundary for all native guest code.

## Verification

Build the test targets and run the native suites as described in the
[native SDK guide](native-sdk.md#build). `native_pe` checks process and thread
TLS, FLS cleanup, CRT exit callbacks, C SEH filters and `finally`, inline TEB
access, PEB module lists, current directory state, image queries, imports,
application DLLs and file grants. It also checks suspended child startup,
resume, completion and exit codes. Invalid images, unavailable exports and
Wasm fuel options must fail with explicit errors.
The suite also checks UCRT `setjmp` imports, zero and negative `longjmp`
return values, floating-point control state and `finally` handlers during jumps.
It also runs the Windows command processor with an echo command and checks
that unavailable NT and GUI platform calls fail explicitly.
The command processor also reads commands from an inherited pipe and returns the
requested exit code. With Windows reference targets enabled,
`native_pe_console` sends keyboard commands through a pseudoconsole and checks
the output and exit code.
`native_mui` checks messages, strings and named resources in English and French,
thread language changes, fallback, main-image resources, invalid satellites and
the command processor's version and directory output. It also checks that an
unmounted host resource file remains unavailable.

`native_crt` runs the CRT fixture through both native entry paths.
`native_control_events` covers console callbacks in both paths when the
Windows reference targets are configured. See the
[verification guide](verification.md#backend-coverage) for the complete matrix.
