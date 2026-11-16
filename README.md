# WANI

WANI (WebAssembly NT Interface) runs WebAssembly programs on Windows through a small, versioned NT-level interface. A session broker owns file access and resource policy. An NT-only worker executes the guest and forwards permitted operations to the broker.

WANI uses the host NT kernel directly. Its design draws on WASI, WALI, gVisor, CheerpX, and Drawbridge. The guest SDK runs simple Win32 C file programs through WINE functions compiled to WebAssembly. See the [Win32 SDK guide](docs/win32-sdk.md) to compile your own program.

The [host boundary](docs/host-boundary.md) sits half a level above NTAPI. It reuses
NT semantics, status values, and records while separating session policy from
Windows execution mechanisms. It preserves the existing guest ABI and direct
Windows I/O path. Windows x64 is the current host implementation.

## Run a program

The current runtime targets Windows x64. Validation is performed on Windows Server 2025, build 26100. After building, run from the source checkout:

```powershell
New-Item -ItemType Directory input, output
[IO.File]::WriteAllText("$PWD\input\input.bin", 'Hello, Windows!')
.\build\wani.exe run .\build\uppercase.wasm .\input .\output
Get-Content .\output\output.bin
```

The example converts ASCII lowercase letters to uppercase. All other bytes are preserved. The output directory must exist, and `output.bin` must not already exist. A failed run can leave a partial newly created output file.

```text
wani run <module.wasm> <input-directory> <output-directory> [options] [-- arguments...]
wani --version
```

| Option | Default | Purpose |
| --- | --- | --- |
| `--memory-mib` | 16 | Maximum guest linear memory, up to 256 MiB |
| `--handles` | 64 | Maximum open guest file handles, up to 4,096 |
| `--write-mib` | 64 | Cumulative write budget and maximum file extent, up to 4,096 MiB |
| `--gas` | 10,000,000,000 | Engine-weighted execution budget |
| `--timeout-ms` | 30,000 | Session deadline, up to one hour |

The command preserves the application's 32-bit exit value. Runtime failures return nonzero and include engine trap details when available. Application arguments follow `--`; stdout and stderr remain separate and support byte-preserving redirection. See the [command-line contract](docs/commandline.md).

## Guest interface

Guests use [wani/abi.h](include/wani/abi.h), import functions from `wani_v1`, and export `wani_main() -> i32`. The interface supports opening, reading, writing, and closing ordinary files with explicit offsets. Operation errors use NTSTATUS values. Invalid guest-memory arguments trap execution.

Input directory grant 1 permits reads. Output directory grant 2 permits creation of new files. Both grants permit directory enumeration. Paths are relative UTF-8 paths. The broker rejects parent traversal, alternate data streams, and reparse-point traversal. Handles belong to one session and cannot be reused after closing.

The supported guest configuration is single-threaded wasm32 integer code. It has no WASI imports or native DLL loading. The source build also runs a simple Win32 file program through WINE file functions compiled from the complete translation unit to WASM; see [Win32 integration](docs/win32-integration.md) for its tested behavior. See the [runtime contract](docs/runtime-design.md) for layouts and limits.

## Build on Windows

Required tools: PowerShell 7.4+, Visual Studio 2022 with x64 C++ tools, CMake 3.25+, Ninja, Git, Windows WASI SDK 34, and `widl.exe` (available in MSYS2's MinGW-w64 tools).

Keep the source and build directories on a Windows filesystem. From the source checkout:

```powershell
.\scripts\build.ps1 -WasiSdkDirectory 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
```

Initialize the WINE submodule with `git submodule update --init` before building. The build script discovers Visual Studio, fetches the pinned wasm3 revision if absent, validates the WINE checkout, builds the runtime and guest programs, and runs the tests. `-EngineDirectory` and `-WineDirectory` can select existing unmodified checkouts at the pinned revisions. WSL is not required for building or running WANI.

For the native performance comparison, see [measurements](docs/benchmarks.md). The [verification guide](docs/verification.md) maps the current scope to tests and remaining limits.

## Isolation model

The engine and native adapters are trusted. Guest WASM can access external resources only through linked imports. Workers run under the current user's account; an engine escape can expose that account's authority. This release does not claim containment after an engine escape.

The worker loads only its image and `ntdll.dll`. The broker duplicates only the two channel handles into the worker, applies process memory and lifetime limits, and cleans up owned file handles when a session ends. Each session has its own broker and worker.

## Project direction

Future work includes broader WINE and NT coverage, deterministic record/replay, instrumentation, copy-on-write process cloning, GUI support, and dynamic translation of existing binaries. Each requires separate acceptance tests. The implementation uses C++17, MSVC, and CMake; WINE integration uses a pinned, read-only submodule and small header/source patches applied to generated files.

Original WANI code is Apache-2.0. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies.

Directory discovery is supported through WINE find APIs and `NtQueryDirectoryFile`.
The [directory guide](docs/directory-enumeration.md) describes supported records,
wildcards, cursor behavior, isolation, and the `scan.wasm` example.
