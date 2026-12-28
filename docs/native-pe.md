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
PAL memory, mapped images, generated module images and static TLS storage.
Wasm fuel, AOT cache, translation and multi-worker options require `run`.

## Module resolution

The loader has a guest module table. Windows loads the worker and its host
dependencies before guest execution. Guest import resolution uses the WANI
table, including for explicit `ntdll.dll` imports and paths.

Built-in Wine/WANI modules take priority over copies in the application
directory. The module names come from `guest/modules.inc`. The current
native build combines selected Wine translation units and WANI NT services
in `wani-win32.dll`. The guest sees separate PE module images with export
tables and entry thunks. These thunks call that shared implementation.
The build generates DLL bindings, named exports, available ordinals, `Zw`
aliases and API-set mappings from the pinned Wine specifications.
Extend the native export subset in `sdk/native-pe.def`.

`ntdll` provides the supported NT and RTL calls plus WANI implementations of
`LdrLoadDll`, `LdrGetDllHandle`, `LdrGetProcedureAddress` and `LdrUnloadDll`.
The Win32 loader APIs use the same table. Missing exports report the module
and symbol. Guest resolution has no Windows system DLL fallback.

For other dependencies, the loader uses the application's guest directory,
or an explicit guest path. This path also permits Wine PE DLLs whose
imports fit the supported API subset. A Wine DLL with Unix-call dependencies
requires a WANI adapter for those calls. Application DLLs must meet the same
import requirements. Search through `PATH`, side-by-side dependency selection
and native DLL overrides require further loader work.

## Execution support

The loader supports PE32+ x64 images, `DIR64` relocations, imports by name
and available ordinal, forwarded exports, eager delay-import binding,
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

The initial subset targets C applications with supported Win32/NT imports.
The native package has no guest CRT. Standard CRT startup requires a guest
CRT implementation or a compatible application-provided CRT DLL.
Full guest SEH/C++ exception dispatch, GUI services, process creation and
general host callback entry require further implementation. Function-table
registration supplies unwind metadata; guest exception dispatch needs its
own acceptance tests. Programs that issue direct system calls are outside
this execution contract. The LPAC process boundary remains the security
boundary for all native guest code.

## Validation

Run `ctest --test-dir build -R '^(native_pe|native_sdk)$' --output-on-failure`.
The native PE fixture links against Windows import libraries and an ordinary
application DLL. It has no WANI imports. It tests process/thread TLS,
inline TEB access, the PEB module list, LastError, application and API-set
loading, named and ordinal exports, forwarded exports, eager delay imports, Win32 and NT
file writes, and stdout. The runner checks read-only mounts, conflicting
system DLL filenames, missing Wine exports, invalid PE input and rejection
of Wasm fuel options. The native SDK test checks the existing relinked path.
