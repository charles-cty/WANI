# Large module input, 2026-12-06

Generated Win32Wasmify modules can retain more than 16 MiB of code, model data
and debug sections. A 22688360-byte callback module exposed the old input
limit. C++ transport and Rust AOT compilation now allow 256 MiB input. The
compiled-artifact limit stays 64 MiB. Guest linear-memory accounting is separate.
The wire record layout and transport version are unchanged.

`tests/large-modules.ps1` appends a valid 24 MiB custom section to standard
wasm32 and native wasm64 fixtures. Each module is compiled through `wani.exe`
with caching disabled. The test checks its address width and nonempty compiled
artifact. Both widths passed on Windows. This tests the launcher-to-compiler
path through both input limits.

The existing Win32Wasmify native DLL file/mapping integration also ran twice
against the rebuilt runtime and returned 13. It checks both guest widths,
relocated exports, release/remap and a missing source file. Worker times were
11.2978 and 10.2765 ms; compile times were 207.8058 and 199.0312 ms.

The Windows-local integration build has BUILD_TESTING disabled and no WASI SDK
configured. For this run, the exact `tests/standard-zero.S` and `tests/guest.c`
sources were compiled with WSL Zig and linked with wasm-ld. Both modules passed
wasm-tools validation, then were copied into the Windows-local build directory.
The new PowerShell test ran from the Windows-local source directory. Normal
CTest builds use their existing WASI SDK fixtures.

The runtime was rebuilt with Visual Studio 2022, CMake, Ninja and the already
installed global Rust 1.97.1. No new toolchain environment was created.
That installation is now the global Windows default. An unnecessary
`rustup.exe update stable` download was stopped after the installed version
was found; the stopped process returned -1.

The first build copied only the changed protocol header into an older staging
snapshot. It failed on the newer WANI_DIRECTORY_PEEK_NEXT constant. Copying all
current tracked root sources restored consistency. The next build selected
global stable Rust 1.93.1, which is below Wasmtime's required 1.95. Setting the
process-local RUSTUP_TOOLCHAIN to the installed global 1.97.1 resolved the build.
Both failures came from `cmake.exe --build $build -j 4` after Visual Studio
environment initialization. CMake/Ninja used its generated cmd.exe wrapper for
the multi-command Rust rule; direct invocations use PowerShell.

The WSL wasm-ld version did not accept `--no-stack-first`. Its default layout
already places data first. The same commands succeeded without that option:

```sh
wasm-ld -m wasm32 --no-entry --export=wani_main --allow-undefined --export-memory --global-base=65536 --no-stack-first --initial-memory=262144 build/wani-regression/standard_zero.o -o build/wani-regression/standard_zero.wasm
wasm-ld -m wasm64 --no-entry --export=wani_main --allow-undefined --export-memory --global-base=65536 --no-stack-first --initial-memory=262144 build/wani-regression/abi_tests64.o -o build/wani-regression/abi_tests64.wasm
```
