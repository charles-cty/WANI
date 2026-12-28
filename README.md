# WANI

WANI (WebAssembly NT Interface) is a Windows library OS. Its Win32 SDK
uses Wine and shared NT services for wasm32, wasm64 and native x64 C
applications. Windows x64 is the current host. The broker owns the mount
namespace, I/O grants and resource policy for each process family.

See the [Win32 SDK guide](docs/win32-sdk.md), [native SDK guide](docs/native-sdk.md)
and [broker process contract](docs/broker-processes.md).

[Machine profiles](docs/machine-profile.md) select guest locales, code pages,
time zone, and resource identity. Use `wani machine probe` to capture a source
machine's configuration, and `--machine PATH` to apply a supported profile.

The [host boundary](docs/host-boundary.md) sits half a level above NTAPI. It reuses
NT semantics, status values, and records while separating session policy from
Windows execution mechanisms. Windows x64 is the current host implementation.

## Execution modes

For Wasm, the module's memory address width
selects the compiler configuration and worker. There is no independent mode
option or fallback.

| Guest | Memory model | Runtime | Worker |
| --- | --- | --- | --- |
| wasm32 | Standard Wasm linear memory; pointers are offsets | Unmodified upstream Wasmtime | `wani-worker32.exe` |
| wasm64 | Native addresses; pointers are guest process virtual addresses | WANI Wasmtime fork | `wani-worker.exe` |
| Native x64 | Process addresses | Wine PE DLL package and WANI PAL | Windows EXE launched with `run-native` |
| Existing x64 PE | Process addresses | WANI PE loader, private Wine and WANI NT services | `wani-worker-pe.exe` launched with `run-pe` |

Use [native PE execution](docs/native-pe.md) for existing x64 EXEs with the
supported Win32, NT and CRT imports. Guest DLL resolution uses the packaged Wine DLLs
before application copies, and reports missing exports. Native instructions
execute directly under the existing LPAC and broker boundary.

wasm32 uses standard Wasm instructions and linear offsets. Its section imports
add aliases and read-only views. wasm64 supports native-address memory.
See [Wasm semantics and native memory](docs/wasm-semantics.md) for the
differences, fault handling, and toolchain requirements.

wasm32 supports automatic read-write allocation, memory growth, release for
reuse, queries, and checked copies. Release preserves the linear memory length
and access to the released bytes. Section views support read-only, copy-on-write
and shared writable memory. Fixed placement can reuse a released tracked range.
Separate reservation and commitment, private page protection, decommit, reset,
and page locking require wasm64. wasm64 retains these native memory operations within the
supported NT subset. Its VM manager supports shared-quota recovery from idle
heap pages, a bounded Placeholder address pool, and VEH fault diagnostics. See
[native address memory](docs/native-address-memory.md) for these mechanisms.

All SDK backends share Wine CRT sources and guest process services. Native
x64 uses real Wine PE modules and a register-context adapter for C SEH. See the
[CRT guide](docs/c-runtime.md) for ABI details and remaining limits.

Both Wasm widths support Win32 threading. Wasm SDK programs require shared
memory, atomics, and bulk memory. The SDK defaults to wasm32; pass
`-AddressBits 64` to the application build script for wasm64.
The [calls and events contract](docs/calls-and-events.md) defines downcalls,
upcalls, guest callbacks, console events, and the API coverage limits.

To support wasm32 WANI programs on a new kernel, a host can use a standard
runtime with these Wasm features and implement the WANI imports, thread
integration, and resource rules. No changes to Wasm instruction execution are
required. wasm64 requires the native-address runtime extension and the host's
memory mapping and fault services. See [execution modes](docs/execution-modes.md)
for the complete contract.

## Run a program

The current runtime targets Windows x64. Validation is performed on Windows Server 2025, build 26100. After building, run from the source checkout:

```powershell
New-Item -ItemType Directory input, output
[IO.File]::WriteAllText("$PWD\input\input.bin", 'Hello, Windows!')
.\build\wani.exe run .\build\win32\uppercase.wasm --mount-ro 'C:\' $PWD --mount 'C:\output' "$PWD\output" --cwd 'C:\'
Get-Content .\output\output.bin
```

The example converts ASCII lowercase letters to uppercase. All other bytes are preserved. The output directory must exist, and `output.bin` must not already exist. A failed run can leave a partial newly created output file.

```text
wani run <module.wasm|package-directory> [options] [-- arguments...]
wani run-native <x64-application.exe> [options] [-- arguments...]
wani run-pe <x64-application.exe> [options] [-- arguments...]
wani --version
```

| Option | Default | Purpose |
| --- | --- | --- |
| `--memory-mib` | 16 (Wasm), 64 (`run-native`), 128 (`run-pe`) | Total linear memory limit for wasm32; guest mapping commitment limit for wasm64 and native x64; family total up to 256 MiB |
| `--handles` | 64 | Family capacity for guest handle grants; range locks have a separate limit; up to 4,096 |
| `--write-mib` | 64 | Cumulative write budget and maximum file extent, up to 4,096 MiB |
| `--gas` | 10,000,000,000 | Wasm execution budget; valid with `run` |
| `--workers` | 16 | Live guest process limit, including the root; up to 64 |
| `--host-memory-mib` | 8192 | Aggregate worker and compiler Job memory limit; up to 65536 MiB |
| `--timeout-ms` | 30,000 | Session deadline, up to one hour |
| `--no-stdin` | Off | Disable inherited standard input, including console input |
| `--no-stdout` | Off | Disable inherited standard output |
| `--no-stderr` | Off | Disable inherited standard error |

The command preserves the application's 32-bit exit value. Runtime failures return nonzero and include engine trap details when available. Application arguments follow `--`; stdout and stderr remain separate and support byte-preserving redirection. See the [command-line contract](docs/commandline.md).

The [guest registry](docs/registry.md) is shared by the workers in one run.
Use `--registry-hive PATH` to keep its data across runs.

## Guest interface

Applications use a standard C `main` and the [Win32 SDK](docs/win32-sdk.md).
The application build script uses Clang from Windows WASI SDK 34 by default.
Pass `-ZigExecutable` to compile the application with `zig cc`.
Win32 file, directory, and stream operations go through WINE and the guest NT
adapter to the broker. Explicit mounts construct the guest namespace. More
specific mounts shadow their parent; at the same point the last mount wins.
Paths such as `input/` and `output/` are ordinary relative paths. No drive or
host directory is exposed by default. See the [mount namespace](docs/namespace.md).

The SDK links functions
from the complete WINE file, volume, memory, process, synchronization, and
bcryptprimitives translation units. See the [NT coverage guide](docs/nt-coverage.md)
for supported entry points and modes, and the [runtime contract](docs/runtime-design.md)
for the internal `wani_v6` imports.

## Build on Windows

Required tools: PowerShell 7.4+, Visual Studio 2022 with x64 C++ tools, CMake 3.25+, Ninja, Git, Windows WASI SDK 34, Zig, and `widl.exe` (available in MSYS2's MinGW-w64 tools).

Keep the source and build directories on a Windows filesystem. From the source checkout:

```powershell
.\scripts\build.ps1 -WasiSdkDirectory 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
```

Initialize the WINE and Wasmtime submodules with `git submodule update --init` before building. The AOT compiler and worker use Rust 1.95 or later for `x86_64-pc-windows-msvc`. The build script discovers Visual Studio, validates the WINE checkout, builds the runtime and guest programs, and runs the tests. Use `-WineDirectory` to select an unmodified checkout at the pinned revision. Build and run WANI from a Windows-local directory.

Set `-NativeSdkDirectory C:\Temp\wani-sdk` to include native execution. The
native package is built with Wine's build system on Linux or WSL. Build the
package before CMake configures the Windows host. See the
[native SDK guide](docs/native-sdk.md#build).

The default build produces both Wasm workers and an AOT compiler that selects the matching
engine for each module. Cargo obtains upstream Wasmtime for wasm32; the
Wasmtime submodule supplies the wasm64 fork. AOT artifacts are specific to the
engine and host target. Recompile the source Wasm on the destination host.

`wani run` reuses a local, authenticated AOT cache by default. Use
`wani compile program.wasm` to prepare it in advance. `--cache require` runs
only with an existing entry; `--cache off` measures compilation on each call.
See [AOT cache policies and metrics](docs/aot-cache.md).

For the optional `wani-worker32-st-wasm3` target, set `WANI_WASM3_DIR` to the
install directory of a Windows x64 static package from `tools/wasm3-package`.
Build that package separately with `clang-cl`, then build the worker target
with the regular WANI toolchain. The worker accepts raw single-thread wasm32
through the worker protocol.

The [project performance suite](docs/benchmarks.md) compares native, wasm32 and
wasm64 compilation, startup, computation, I/O, threads and memory. The
[verification guide](docs/verification.md) maps the current scope to tests and remaining limits.

## Isolation model

The broker owns all application resource grants. The worker runs under a fresh
less-privileged AppContainer identity with zero capabilities. The sandbox
assumes the worker can be compromised. The broker validates requests before
using its resource grants. Windows objects granted to all restricted application
packages are part of the LPAC environment.

The wasm64 worker loads only its image and `ntdll.dll`. The wasm32 worker also
loads the Windows libraries required by upstream Wasmtime. The broker duplicates
only the startup channel handles into the worker, applies process memory and
lifetime limits, and cleans up owned file handles when a session ends.
Native execution uses an SDK-linked EXE or `wani-worker-pe.exe` with the
private `wani-pal.dll` and packaged Wine PE DLLs. Guest imports resolve through
the DLL export tables;
the native paths retain the LPAC, Job and broker resource boundaries.

## Project direction

Future work includes broader Wine and NT coverage, additional C++ exception ABIs,
deterministic record/replay, instrumentation, copy-on-write process cloning,
GUI support and broader translation coverage. Each requires separate acceptance tests. The implementation uses C++17, MSVC, and CMake; WINE integration uses a pinned, read-only submodule and small header/source patches applied to generated files.

The [PAL roadmap](docs/pal-roadmap.md) records the work to simplify the virtual
device and file contract and to add I/O, synchronization, and memory services.

Original WANI code is Apache-2.0. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies.

Directory discovery is supported through WINE find APIs, `NtQueryDirectoryFile`,
and `NtQueryDirectoryFileEx`.
The [directory guide](docs/directory-enumeration.md) describes supported records,
wildcards, cursor behavior, isolation, and the `scan.wasm` example.
