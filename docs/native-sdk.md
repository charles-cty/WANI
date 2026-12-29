# Native x64 runtime package

The native package contains real Wine PE DLLs and `wani-pal.dll`. Applications
use ordinary Windows imports. Both `run-native` and `run-pe` execute the image
through `wani-worker-pe.exe` in the LPAC and broker process boundary.

Wine's build system owns the complete module source lists, `.spec` export
rules, data exports, ordinals, forwarding and import libraries. WANI links its
NT service adapter into the packaged `ntdll.dll`. Other modules retain their
own Wine implementations and state. The Wasm backends continue to use the
static SDK and its PE execution adapters.

## Build

Initialize the pinned submodules. On Linux or WSL, install LLVM and Clang 20,
GNU Make, GCC, MinGW-w64 x64 tools, Bison, Flex, Wine's `widl`, Python, Git,
and uv. Wine's configure script reports any additional build dependencies.
The build uses a separate exported source tree and leaves the submodule
unchanged.

```bash
scripts/build-native-sdk.sh out/sdk-native
mkdir -p /mnt/c/Temp/wani-sdk
cp -a out/sdk-native/. /mnt/c/Temp/wani-sdk/
```

From an x64 Visual Studio developer PowerShell, configure and build the host:

```powershell
cmake.exe -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DWANI_NATIVE_SDK=C:/Temp/wani-sdk
cmake.exe --build build -j 4
ctest.exe --test-dir build -R '^(native_sdk|native_pe|native_crt|sdk_architecture)$' --output-on-failure
```

On Windows, `scripts/build-native-sdk.ps1` invokes the Linux build through WSL.
It copies the inputs to a temporary WSL directory, builds there, and copies the
complete package to the requested Windows output directory. Install the Linux
tools above in the default WSL distribution.

```powershell
.\scripts\build-native-sdk.ps1 -OutputDirectory C:\Temp\wani-sdk -WineDirectory "$PWD\third_party\wine"
```

CMake requires the package to exist. It checks the package source identity
against the runtime sources. Rebuild the package after guest ABI, NT adapter,
Wine patch or generator changes. CMake copies the DLLs into `build/wine` and
sets the read and execute grants needed by the LPAC worker.

The build checks the required exports in `sdk/native-contract.json` and the
ordinary import closure of every packaged DLL. It resolves named and ordinal
imports, API sets and export forwarding. A required Wine stub fails the build.
The `virtual_exports` map selects the WANI DLLs built from `sdk/virtual` and
lists their required exports. These DLLs use WANI metadata. Wine DLLs retain
the stub annotations from their upstream specifications.
`native-package.json` records each DLL's digest, Wine stub exports, explicit
unsupported entry points, source identity and Wine revision.
`native-package.sha256` lets the broker check the deployed DLL set and bytes
before it starts a native session. Copy both files with the DLLs.

## Delivery

Keep these files together:

```text
wani.exe
wani-worker-pe.exe
wani-pal.dll
licenses/
wine/
  apisetschema.dll
  ntdll.dll
  kernel32.dll
  kernelbase.dll
  ucrtbase.dll
  msvcrt.dll
  native-package.json
  native-package.sha256
  ...
```

The worker reads packaged modules from its own `wine` directory. Application
DLLs come from the guest mount namespace. The package directory supplies the
runtime; its contents must match the worker's build identity. Preserve the
package's LPAC read and execute grants when copying it.
The default guest memory limit is 64 MiB for native execution. Complete Wine
DLLs and their initialized state count against that limit.

## Applications

Build an ordinary Windows x64 PE. The native examples use the Windows SDK
import libraries and the dynamic CRT. No WANI Win32 import library or custom
startup is required.

```powershell
.\build\wani.exe run-native .\build\uppercase-wani.exe --mount-ro 'C:\' $PWD.Path --mount 'C:\output' "$PWD\output"
```

The broker retains file grants, handle limits, write quotas, process limits
and cancellation. The NT adapter uses the shared PAL handlers. NT operations
without a WANI implementation return an explicit unsupported status. Native
instructions execute directly inside the LPAC worker.

See [native PE execution](native-pe.md) for module loading, TLS, callbacks
and runtime limits.
