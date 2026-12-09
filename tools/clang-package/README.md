# Windows C ABI compiler

Build LLVM 21.1.8 with the small `llp64.patch` to compile wasm64 C with
32-bit `long`, 64-bit pointers and 64-bit `size_t`. The Wasm calling convention,
instruction set and memory address width are unchanged. The compiler defines
`__WANI_LLP64__` when this ABI is selected.

Use a Windows-local LLVM source checkout and initialize the build with:

```powershell
.\build.ps1 -LlvmSource C:\work\llvm-project -BuildDirectory C:\work\clang-build -InstallDirectory C:\work\wani-clang -Jobs 4
```

Select the ABI with `-Xclang -target-abi -Xclang llp64`. Compile all C objects
linked into the same wasm64 SDK application with this data model. Windows
interface records retain their fixed widths. The SDK build checks the selected
compiler before compilation. Use the matching SDK archive and headers.

The standard wasm32 data model already has 32-bit `long` and needs no ABI
selection. Keep the WASI SDK linker and compiler runtime used by the SDK build;
this package supplies the C frontend and Wasm code generation.

Set `WANI_CLANG` to the installed `bin\clang.exe` path before building the
SDK. For CMake, set `WANI_CLANG_EXECUTABLE` to the same path. Use Zig 0.16.0
for the SDK's typed PE adapter. Applications must use the compiler selected
by the SDK's `c-abi.txt` file. The SDK build and application build scripts
accept an explicit `-ClangExecutable` path.
