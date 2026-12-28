# Native x64 SDK

Use [native PE execution](native-pe.md) for an existing x64 EXE. This guide
covers applications linked directly against the native SDK.

WANI implements a Windows library OS. The target API, execution model and
host are separate choices. Windows x64 is the current host. All SDK backends
use the same Wine revision, CRT sources, NT implementation and broker.

| Target | Application calls | Execution support |
| --- | --- | --- |
| wasm32 or wasm64 | Wine and guest NT code in the SDK archive | Wasm imports and the selected engine |
| Native x64 | EXE imports from `wani-win32.dll` | Native C calls to the PAL in the same DLL |

The DLL contains Wine and WANI code. The EXE links against the SDK import
library. The Windows reference build links against the Windows SDK instead.
Use source with a C `main` and imports available in the generated
`wani-win32.def`. The SDK builds the shared Wine CRT and starts it before
application constructors and `main`. Native child processes use the common
broker service and the PE worker. SDK applications require a new link. Direct
system calls and calls to other host DLLs are outside the contract.

## Build

Initialize both pinned submodules with `git submodule update --init`.
Native SDK builds require LLVM 18, Python, uv, Git and Wine's `widl`.
On Windows, put the LLVM tools, `python.exe`, `uv.exe` and `widl.exe` on PATH.
Use an x64 Visual Studio developer PowerShell with CMake, Ninja and Rust.
CMake builds the native SDK when `WANI_NATIVE_SDK` names its output directory:

```powershell
cmake.exe -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DWANI_NATIVE_SDK=C:/Temp/wani-sdk
cmake.exe --build build -j 4
ctest.exe --test-dir build -R '^(native_sdk|native_pe|native_crt|sdk_architecture)$' --output-on-failure
```

Set `WANI_NATIVE_WINE_DIR` if the pinned Wine checkout is outside the source
tree. `scripts/build-native-sdk.ps1` also builds the SDK directly:

```powershell
.\scripts\build-native-sdk.ps1 -OutputDirectory C:\Temp\wani-sdk -WineDirectory "$PWD\third_party\wine"
```

On Linux or WSL, install LLVM and Clang 18, Wine's `widl`, Python, Git and uv.
Build in a Linux directory and copy the complete SDK to a Windows directory:

```bash
scripts/build-native-sdk.sh out/sdk-native
mkdir -p /mnt/c/Temp/wani-sdk
cp -r out/sdk-native/. /mnt/c/Temp/wani-sdk/
```

Use matching runtime sources on Windows. CMake checks the copied SDK identity
and rebuilds it after source changes, using the Windows tools above.

For a full build, supply `-NativeSdkDirectory C:\Temp\wani-sdk` to
[`scripts/build.ps1`](../scripts/build.ps1) along with the Windows WASI SDK.
The `execution_targets` test compares the same `uppercase.c` source on
the Windows reference, both Wasm widths, WANI native SDK and WANI native PE.
It checks binary output, read-only mounts, handle limits and the exact prefix written at a 1 MiB quota.
The SDK tests also check TLS, suspended threads, events and IOCP. They
wait on a primary thread handle and an event in one call, then use an APC
to interrupt `SignalObjectAndWait`. See the [object wait contract](runtime-design.md#object-waits).

## Run

Keep the EXE and DLL together. Create `input\input.bin` and an empty
`output` directory under the working directory. Then run the program.

```powershell
.\build\wani.exe run-native .\build\uppercase-wani.exe --mount-ro 'C:\' $PWD.Path --mount 'C:\output' "$PWD\output"
```

The broker starts the EXE as a worker in a low-privilege AppContainer
(LPAC) and a Job. The DLL starts the PAL before it calls the application's
`main`. A native application shares its address space with the worker.
Treat the broker process as the authority boundary. Native pointers can
refer to the stack, TLS and images. The `--memory-mib` budget covers PAL
allocations. Use `--host-memory-mib` and `--timeout-ms` for host limits.
Wasm fuel, AOT cache and translation options require `run`. Native worker
limits apply through the same broker process registry.

The build disables the DLL's embedded manifest and grants restricted
application packages read and execute access to that DLL only. When moving
the binaries, preserve the DLL access control list. If a copy loses the
grant, restore it on the copied DLL with the following command.

```powershell
icacls.exe .\wani-win32.dll /grant '*S-1-15-2-2:(RX)'
```

## Extend the SDK

Add implementations to the shared source lists and interface policy.
The build discovers native exports from compiled symbols and pinned Wine
specifications. `native-capabilities.json` includes unavailable dependencies.
CMake regenerates the SDK after source changes and verifies its identity
against the runtime. The worker checks the identity again at startup.
The build prefixes guest symbols and rejects unresolved calls outside the
service declarations and explicit execution adapters.
The application link omits the default Windows import libraries. Check the
EXE with `dumpbin.exe /imports`. The sample imports Win32 functions from
`wani-win32.dll` and the compiler stack probe from `ntdll.dll`.

The [service table](../src/worker/services.inc) selects the shared PAL
handlers. [Native bindings](../sdk/native-bindings.py) use the C declarations.
Wasm uses the existing signatures. Thread entry, stack and TLS setup belong
to the execution target. A native thread entry is pointer-sized. A Wasm
table index always uses 32 bits.

See the [shared runtime rules](runtime-design.md#shared-state-and-backend-responsibilities)
for state ownership and build identity, and the
[verification guide](verification.md#backend-coverage) for test target names.
