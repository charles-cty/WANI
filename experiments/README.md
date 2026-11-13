# Feasibility experiments

These experiments test an NT-only WebAssembly worker and an isolated WINE source component. See [the results](../docs/feasibility.md) for scope, evidence, and limits.

## Run on Windows

Use PowerShell 7.4 or later, Visual Studio with the x64 C++ tools, CMake, Ninja, Git, and Windows WASI SDK 34. Keep the source and build directories on a Windows filesystem. When starting from WSL, copy the source to Windows first; UNC paths are used only for that copy.

From a Windows-local source checkout:

```powershell
$source = (Get-Location).Path
$work = Join-Path $env:TEMP 'wani-feasibility'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work
Invoke-WebRequest 'https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-34/wasi-sdk-34.0-x86_64-windows.tar.gz' -OutFile wasi-sdk.tar.gz
tar.exe -xf wasi-sdk.tar.gz
& "$source\experiments\run.ps1" -SourceRoot $source -WorkRoot $work -Wine
```

The script discovers Visual Studio with `vswhere.exe`, initializes its toolchain, fetches pinned sources, compiles the guest modules, builds the native programs, checks imports and the link map, and runs CTest. Pass `-WasiSdk` to use another installation directory. Omit `-Wine` to run the engine experiment alone. All generated files stay under `WorkRoot`.

`out/imports.txt` records the worker's DLL imports. `out/tests.xml` records the integration test results. `build/nt_worker.map` must contain none of the unavailable CRT entry points. The worker checks its loaded modules before and after guest execution.

## Source and license boundaries

Original experiment code is Apache-2.0, as specified in the root `LICENSE`.

| Dependency | Pinned source | License | Use |
| --- | --- | --- | --- |
| wasm3 | `28ecb9af6d2040e474a70f7cb7f43666740141fb` | MIT | Embedded interpreter, unchanged source |
| WINE | `7384c8babcaa411a0014bf223068a633d7bfa899` | LGPL-2.1-or-later for `large_int.c` | Two integer-conversion functions |
| WASI SDK | 34.0, Windows x64 | LLVM and bundled component licenses | Guest compiler and linker; no WASI libc is linked |

The wasm3 clone retains its license. The WINE download retains the complete source file, its copyright header, and `COPYING.LIB`. This isolated experiment downloads one WINE translation unit; full integration will use the agreed read-only submodule. The four headers under `wine-integer/include` are a limited compile adapter, not WINE's full header set or a guest SDK.

Generated binaries are local research artifacts. Before distributing a combined binary, provide the applicable notices, source, and material needed to rebuild or relink the WINE portion under its license. The fetch and build steps here support that work; they do not constitute a reviewed distribution package.

## Test contract

The engine module exercises memory reads and writes, the last valid byte, the first invalid byte, `UINT32_MAX`, refusal to grow memory past its declared maximum, and termination of an infinite loop by an instruction budget. Expected traps are inspected by the test host; the future WANI runtime will terminate guests on ABI violations according to its own contract.

The WINE corpus contains 15 boundary values and 128 reproducible random 64-bit values, each tested with eight bases. Expected digit strings come from .NET conversion. The tests compare status, output length, termination, and the entire surrounding buffer. They exercise exact-fit, undersized, oversized, odd-byte Unicode capacities, invalid bases, and null ANSI destinations. The same corpus and assertions run against native WINE and WINE compiled to WASM.

The odd-byte Unicode case explicitly characterizes an upstream overrun of the advertised capacity; the actual test allocation contains the write. It is not treated as a safe WANI buffer contract. See the results for the concrete example.

## Failure codes

The launcher reports the worker's numeric exit code. Zero means all checks passed.

| Worker code | Failure |
| --- | --- |
| 10, 16 | Unexpected loaded module before or after execution |
| 11, 12, 15 | Environment, runtime, or NT heap allocation |
| 13 | Engine parse, load, lookup, call, or result retrieval |
| 14 | Guest test returned a failed check |
| 20–24 | Memory-boundary test |
| 25, 26, 30, 31 | Memory-growth test |
| 27–29 | Execution-budget test |
| 90 | An abort path was reached |
| 91 | Launcher terminated the worker after a wait/resume failure |

The native WINE executable reports the first failed assertion number. The launcher waits at most ten seconds for normal completion.

