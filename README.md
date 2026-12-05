# WANI

WANI (WebAssembly NT Interface) runs WebAssembly programs on Windows through a small, versioned NT-level interface. A session broker owns file access and resource policy. An NT-only worker executes the guest and forwards permitted operations to the broker.

WANI uses the host NT kernel directly. Its design draws on WASI, WALI, gVisor, CheerpX, and Drawbridge. The guest SDK runs simple Win32 C file programs through WINE functions compiled to WebAssembly. See the [Win32 SDK guide](docs/win32-sdk.md) to compile your own program.

The [host boundary](docs/host-boundary.md) sits half a level above NTAPI. It reuses
NT semantics, status values, and records while separating session policy from
Windows execution mechanisms. Windows x64 is the current host implementation.

## Run a program

The current runtime targets Windows x64. Validation is performed on Windows Server 2025, build 26100. After building, run from the source checkout:

```powershell
New-Item -ItemType Directory input, output
[IO.File]::WriteAllText("$PWD\input\input.bin", 'Hello, Windows!')
.\build\wani.exe run .\build\win32\uppercase.wasm .\input .\output
Get-Content .\output\output.bin
```

The example converts ASCII lowercase letters to uppercase. All other bytes are preserved. The output directory must exist, and `output.bin` must not already exist. A failed run can leave a partial newly created output file.

```text
wani run <module.wasm> <input-directory> <output-directory> [options] [-- arguments...]
wani --version
```

| Option | Default | Purpose |
| --- | --- | --- |
| `--memory-mib` | 16 | Guest committed memory limit, up to 256 MiB |
| `--handles` | 64 | Separate limits for open guest file handles and outstanding range locks, each up to 4,096 |
| `--write-mib` | 64 | Cumulative write budget and maximum file extent, up to 4,096 MiB |
| `--gas` | 10,000,000,000 | Engine-weighted execution budget |
| `--timeout-ms` | 30,000 | Session deadline, up to one hour |
| `--stdin` | Off | Grant the guest read access to redirected standard input |
| `--console-input` | Off | Grant the guest read access to an inherited console input handle |

The command preserves the application's 32-bit exit value. Runtime failures return nonzero and include engine trap details when available. Application arguments follow `--`; stdout and stderr remain separate and support byte-preserving redirection. See the [command-line contract](docs/commandline.md).

## Guest interface

Applications use a standard C `main` and the [Win32 SDK](docs/win32-sdk.md).
The application build script uses Clang from Windows WASI SDK 34 by default.
Pass `-ZigExecutable` to compile the application with `zig cc`.
Win32 file, directory, and stream operations go through WINE and the guest NT
adapter to the broker. Application paths use the `input/` and `output/` grant
prefixes. The input grant permits reads. The output grant permits file creation,
mutation, and removal. Both grants permit directory enumeration.

The SDK targets wasm32 and wasm64 C code and supports basic Win32 threading,
anonymous shared mappings, and read-only and copy-on-write file mappings. It links functions
from the complete WINE file, volume, memory, process, synchronization, and
bcryptprimitives translation units. See the [NT coverage guide](docs/nt-coverage.md)
for supported entry points and modes, and the [runtime contract](docs/runtime-design.md)
for the internal `wani_v3` imports.

## Build on Windows

Required tools: PowerShell 7.4+, Visual Studio 2022 with x64 C++ tools, CMake 3.25+, Ninja, Git, Windows WASI SDK 34, and `widl.exe` (available in MSYS2's MinGW-w64 tools).

Keep the source and build directories on a Windows filesystem. From the source checkout:

```powershell
.\scripts\build.ps1 -WasiSdkDirectory 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
```

Initialize the WINE and Wasmtime submodules with `git submodule update --init` before building. The AOT compiler and worker use Rust 1.95 or later for `x86_64-pc-windows-msvc`. The build script discovers Visual Studio, validates the WINE checkout, builds the runtime and guest programs, and runs the tests. Use `-WineDirectory` to select an unmodified checkout at the pinned revision. Build and run WANI from a Windows-local directory.

For the native performance comparison, see [measurements](docs/benchmarks.md). The [verification guide](docs/verification.md) maps the current scope to tests and remaining limits.

## Isolation model

The broker owns all application resource grants. The worker runs under a fresh
less-privileged AppContainer identity with zero capabilities. The sandbox
assumes the worker can be compromised. The broker validates requests before
using its resource grants. Windows objects granted to all restricted application
packages are part of the LPAC environment.

The worker loads only its image and `ntdll.dll`. The broker duplicates only the two channel handles into the worker, applies process memory and lifetime limits, and cleans up owned file handles when a session ends. Each session has its own broker and worker.

## Project direction

Future work includes broader WINE and NT coverage, deterministic record/replay, instrumentation, copy-on-write process cloning, GUI support, and dynamic translation of existing binaries. Each requires separate acceptance tests. The implementation uses C++17, MSVC, and CMake; WINE integration uses a pinned, read-only submodule and small header/source patches applied to generated files.

Original WANI code is Apache-2.0. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies.

Directory discovery is supported through WINE find APIs, `NtQueryDirectoryFile`,
and `NtQueryDirectoryFileEx`.
The [directory guide](docs/directory-enumeration.md) describes supported records,
wildcards, cursor behavior, isolation, and the `scan.wasm` example.
