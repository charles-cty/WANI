# Initial feasibility results

Both narrow experiments passed on 2026-11-12. Proceed with a small brokered ABI prototype using this interpreter configuration as a research baseline. Full WINE integration, production engine selection, and clone safety remain unproven.

## Environment

- Windows Server 2025 Datacenter, x64, build 26100.
- PowerShell 7.6.4; Visual Studio 2022 17.14.41; MSVC 19.44.35229.
- WASI SDK 34.0, reporting Clang 23.1.0-rc3.
- Windows-local source and build directories; no WSL tools in the build.
- Execution under the existing Administrator account, without requesting elevation. Execution as a standard user still needs a separate check.

Exact dependency revisions and reproduction commands are in [experiments/README.md](../experiments/README.md).

## NT-only worker

The MSVC-built worker uses the native PE subsystem and a custom entry point, with no Windows CRT startup. A separate launcher creates it through `RtlCreateUserProcess`, resumes its thread, waits, and reads its exit status. The launcher can use Win32.

The worker embeds unmodified wasm3 source. Build options select integer execution, explicit memory bounds checks, and a single native thread. Floating point, atomics, stack switching, WASM exception handling, memory64, multiple memories, and snapshots are disabled. Thread-local engine state becomes ordinary static state for this single-threaded experiment.

Allocation uses a growable `RtlCreateHeap` heap. Required memory routines and stack probing come from `ntdll.dll`. The Windows SDK's import library omits some CRT-named NTDLL exports, so a small `.def` file provides their import declarations.

MSVC resolves references to unused engine helper functions before eliminating them. Fail-fast definitions satisfy optional file/argument-parsing references. Link-time optimization removes those paths, and the build checks that none of those symbols survives in the link map. They provide no guest file access.

Observed worker imports were all from `ntdll.dll`: `NtTerminateProcess`, `RtlCreateHeap`, `RtlAllocateHeap`, `RtlReAllocateHeap`, `RtlFreeHeap`, `RtlDestroyHeap`, `__chkstk`, `memcpy`, `memmove`, `memcmp`, and `memset`. Loaded-module checks passed before and after execution, permitting only the worker image and NTDLL.

Integration checks passed for the last valid memory byte, two out-of-bounds offsets, denied memory growth, and an infinite loop stopped by the engine's gas budget. The test uses a large initial gas budget so the memory-growth charge does not mask the memory-limit result, then sets a small budget for the loop.

This demonstrates NT-only execution for the exercised embedding. Import and module checks do not prove all possible control-flow paths or detect transient module loads between checks. This experiment also disables MSVC security cookies and reserves/commits an 8 MiB native stack. These are feasibility settings, not production hardening decisions. Native threads, floating point, exception handling, cloning, IPC, and adversarial parser validation require further work.

## WINE component

The complete, unchanged `dlls/ntdll/large_int.c` translation unit compiles with four small adapter headers. The WASM linker retains `RtlLargeIntegerToChar` and `RtlInt64ToUnicodeString` and their reachable code. A minimal guest `memcpy` provides the only external function required by these conversions. No WASI imports are needed.

The native reference compiles the same WINE source with MSVC. Both builds passed 1,144 value/base cases. Each case checks five ANSI capacities, five Unicode capacities, status values, reported lengths, output terminators, surrounding bytes, and null ANSI destinations. This produces 938,080 checks per execution. Digit strings are derived independently through .NET, with both sides of buffer-length boundaries covered.

For example, the value 10 in decimal needs four bytes of UTF-16 digits and two bytes for the terminator. With `MaximumLength = 5`, this WINE revision returns success and writes six bytes. Both native and WASM builds reproduce that behavior. The test allocates enough actual storage and explicitly checks the overrun of the advertised capacity. A future host adapter must enforce its own validated buffer contract; this observation prevents treating WINE as an automatic memory-safety boundary.

The native reference is compiled WINE, not Microsoft's NTDLL implementation. This experiment establishes portability of two pure conversion functions with a limited header adapter. It does not establish Win32 compatibility, WINE build-system support, PE loading, TEB/PEB behavior, TLS, SEH, or threading in WASM.

## Measurements and decision

The observed guest modules were 537 bytes for the engine checks and 36,772 bytes for the WINE corpus. A representative complete CTest run took about 0.14 seconds for two passing integration tests. These are experiment sizes and test durations, not application performance benchmarks.

The engine gate passes for a restricted, single-threaded integer interpreter. The WINE gate passes for an isolated source component. No engine-internal source changes or broad WINE rewrites were needed. The next useful milestone is the brokered file-transform workload, with explicit directory grants, guest-handle ownership, request validation, and cleanup on worker termination.

wasm3 was selected for this experiment because its interpreter could fit the small host adapter. WAMR's existing Windows platform code uses `VirtualAlloc`, `VirtualProtect`, Win32 TLS, and Win32 waits; an NT platform port would be a separate experiment. Wasmtime remains unevaluated for this constraint. No conclusion is drawn that these engines cannot support WANI.

## Issues resolved during the work

- The tool-orchestration JavaScript initially used a PowerShell backtick inside a JavaScript template literal (`"$name`t$($tool.Source)"`). Parsing failed before a shell command ran. Passing the command as a normal string resolved it.
- The installed Windows Clang builds lacked a WASM target. The failing invocation was `& $clang --target=wasm32 -O2 -ffreestanding -nostdlib -c $guestSource -o "$output\guest.o"`. A local Windows WASI SDK installation resolved it.
- `Launch-VsDevShell.ps1 -Arch amd64 -HostArch amd64` internally invoked `cmd.exe` and initially inherited a UNC process directory. Setting both PowerShell's location and `[Environment]::CurrentDirectory` before toolchain initialization removed the UNC warning. Visual Studio initialization and CMake/Ninja also invoke `cmd.exe` internally, which conflicts with a literal prohibition on all such invocations. The required standard toolchain procedure was followed; no direct `cmd.exe` command was issued.
- `cmake.exe --build $build -j 4` first failed on unresolved CRT symbols and emitted MSVC encoding/preprocessor warnings. NT allocation adapters, NTDLL import declarations, removal of unused helpers, `/utf-8`, and `/Zc:preprocessor` resolved these issues without engine edits.
- `ctest.exe --test-dir $build --output-on-failure` first reported worker code 12 because the initial heap lacked `HEAP_GROWABLE`. Enabling heap growth resolved runtime allocation.
- The expanded CTest run reported worker code 26 because the initial gas budget was too small for the memory-growth instruction's charge. Separating the memory test's budget from the loop test's budget resolved the test interference.
- Guessed WAMR and Wasmtime source URLs returned HTTP 404. GitHub's directory API located the WAMR platform files; Wasmtime was left unevaluated. `curl -fsSL https://api.github.com/repos/wine-mirror/wine/commits/master | head -12` also reported a closed output pipe after `head` stopped reading. The subsequent pinned source download succeeded.

## Research sources

- [wasm3 source at the tested revision](https://github.com/wasm3/wasm3/tree/28ecb9af6d2040e474a70f7cb7f43666740141fb/source)
- [WINE integer implementation at the tested revision](https://github.com/wine-mirror/wine/blob/7384c8babcaa411a0014bf223068a633d7bfa899/dlls/ntdll/large_int.c)
- [WASI SDK 34 release](https://github.com/WebAssembly/wasi-sdk/releases/tag/wasi-sdk-34)
- [WAMR Windows platform](https://github.com/wasm-micro-runtime/wasm-micro-runtime/tree/main/core/shared/platform/windows)
- [gVisor architecture overview](https://github.com/google/gvisor)

