# Native x64 SDK

Use [native PE execution](native-pe.md) for an existing x64 EXE. This guide
covers applications linked directly against the native SDK.

WANI implements a Windows library OS. The target API, execution model and
host are separate choices. Windows x64 is the current host. Both execution
models use the same Wine revision, NT implementation and broker.

| Target | Application calls | Execution support |
| --- | --- | --- |
| wasm32 or wasm64 | Wine and guest NT code in the SDK archive | Wasm imports and the selected engine |
| Native x64 | EXE imports from `wani-win32.dll` | Native C calls to the PAL in the same DLL |

The DLL contains Wine and WANI code. The EXE links against the SDK import
library. The Windows reference build links against the Windows SDK instead.
Use source that calls the [listed exports](../sdk/native.def) and has a C
`main`. The current SDK has no guest CRT, dynamic guest DLL loader or child
process support. It requires a new link. Direct system calls and calls to
other host DLLs are outside the contract.

## Build

Initialize both pinned submodules. On Linux or WSL, install LLVM and Clang
18, Wine's `widl`, Python 3, Git and `uv`. Generate the SDK in a Linux
directory. Copy the link inputs and license to a Windows-local directory.
For example, in WSL run the following from the repository root.

```bash
scripts/build-native-sdk.sh out/sdk-native
mkdir -p /mnt/c/Temp/wani-sdk
cp -r out/sdk-native/{win32.obj,wani-win32.def,native-bindings.inc,licenses,source-revision.txt} /mnt/c/Temp/wani-sdk/
```

Use the same source revision on Windows. In an x64 Visual Studio developer
PowerShell with Ninja, CMake and Rust, build the broker and the application.

```powershell
cmake.exe -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DWANI_NATIVE_SDK=C:/Temp/wani-sdk
cmake.exe --build build --target wani uppercase-wani native-sdk-test
ctest.exe --test-dir build -R '^native_sdk$' --output-on-failure
```

For a full build, supply `-NativeSdkDirectory C:\Temp\wani-sdk` to
[`scripts/build.ps1`](../scripts/build.ps1) along with the Windows WASI SDK.
The `execution_targets` test compares the same `uppercase.c` source on
Windows, Native WANI and both Wasm widths. It checks binary output, read-only
mounts, handle limits and the exact prefix written at a 1 MiB quota.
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
Wasm fuel, AOT cache, translation and multi-worker options require `run`.

The build disables the DLL's embedded manifest and grants restricted
application packages read and execute access to that DLL only. When moving
the binaries, preserve the DLL access control list. If a copy loses the
grant, restore it on the copied DLL with the following command.

```powershell
icacls.exe .\wani-win32.dll /grant '*S-1-15-2-2:(RX)'
```

## Extend the SDK

Add Win32 exports to [`sdk/native.def`](../sdk/native.def). Rebuild the
SDK and DLL together. The build retains the selected code, prefixes its
symbols to separate them from the host and rejects unresolved calls
outside the service declarations and a small set of compiler helpers.
The application link omits the default Windows import libraries. Check the
EXE with `dumpbin.exe /imports`. The sample imports Win32 functions from
`wani-win32.dll` and the compiler stack probe from `ntdll.dll`.

The [service table](../src/worker/services.inc) selects the shared PAL
handlers. [Native bindings](../sdk/native-bindings.py) use the C declarations.
Wasm uses the existing signatures. Thread entry, stack and TLS setup belong
to the execution target. A native thread entry is pointer-sized. A Wasm
table index always uses 32 bits.
