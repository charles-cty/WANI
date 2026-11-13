# WANI

WANI executes integer wasm32 guests in an NT-only Windows worker. A session
broker controls file and directory access, standard output/error, and resource
limits. Guests use the versioned interface in `include/wani/abi.h` and export
`wani_main() -> i32`.

Build on Windows x64 with PowerShell 7.4+, MSVC, CMake, Ninja, Git, and WASI SDK 34:

```powershell
.\scripts\build.ps1 -WasiSdkDirectory C:\Tools\wasi-sdk-34.0-x86_64-windows
.\build\wani.exe run .\build\uppercase.wasm .\input .\output
```

The input directory must contain `input.bin`. The output directory must exist;
`output.bin` must be absent. The example converts ASCII lowercase bytes to
uppercase. The build script runs integration, resource-limit, and process
lifecycle tests. Native engine code and host adapters are trusted.

Original WANI source is Apache-2.0. The engine dependency is wasm3 revision
`28ecb9af6d2040e474a70f7cb7f43666740141fb`, licensed under MIT; its checkout
retains the license. Research sources and results are in `experiments/` and
`docs/feasibility.md`.
