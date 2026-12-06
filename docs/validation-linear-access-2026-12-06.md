# Native linear access validation, 2026-12-06

A Win32Wasmify callback module exposed high overhead in native bulk-memory
validation. Its staged PE32 case completed quickly, while generic decoding
spent most CPU time in the Windows kernel. One intermediate process sample
showed 113.703125 seconds in kernel mode and 1.546875 seconds in user mode.
Every small bulk copy queried source and destination page state through
NtQueryVirtualMemory. The interpreter performs many such copies.

The VM now records the contiguous prefix of a native linear reservation that
was committed read/write. It uses this record under the existing VM lock.
Noncontiguous commitments extend the record only when they meet its current
end. Any successful protection change disables the record until release and
reservation. Non-read/write commitments also disable it. Private allocations,
section views and commitment holes retain page queries. Existing SEH access
helpers and validation before mutation remain in place.

The new native VM test covers overlapping copies, the last committed byte,
crossing into reservation without partial mutation, read-only sources, rejected
writes, growth and recommitment after protection changes, release/reuse and
commitment holes. It independently reads Windows VirtualQuery results for all
pages and compares full-page and cross-page read/write decisions. The complete
existing native VM test also passes, including section aliases, guard pages,
offered memory, address waits, quotas and placeholder reuse.

The identical 22684341-byte callback module ran both PE widths, nested staged
callbacks and generic callbacks on the baseline runtime and returned 13. Its
worker took 449486.6407 ms; compilation took 2338.0579 ms. The second baseline
iteration was stopped after that completed result to avoid repeating the long
measurement. With this change, an isolated test runtime returned 13 twice:
worker times 2396.5578/2794.3953 ms, compile times 3609.0725/3091.3112 ms. The
comparison describes this workload.

The isolated runtime was built while the baseline worker was still running.
The native VM object was built through CMake, then linked to a separate
Windows-local output with the object list, libraries and flags from build.ninja.
The launcher, compiler and standard worker were copied beside it. The normal
CMake runtime is also rebuilt before final integration checks.

The normal CMake build returned 13 twice with worker times
2688.3141/1780.8623 ms and compile times 2753.8003/2382.2647 ms. The real SDK
query modules also passed twice per guest width. PE32 worker times were
57.2512/56.4602 ms; PE32+ times were 55.9966/55.8542 ms. The DLL file/mapping
fixture passed twice, and the 24 MiB custom-section compilation regression
passed for standard wasm32 and native wasm64.

CTest passed `native_virtual_memory`, `worker_sandbox` and
`worker_dependencies`. The standard worker is rebuilt from the shared VM
source. Tests use the normal CMake outputs; the temporary comparison runtime
is removed after validation. Rust linker-message warnings and MSVC D9025 for
the intentional `/GL-` SEH-helper override remain unchanged.

After Visual Studio environment initialization, reproduce the native checks:

```powershell
cmake.exe -S $source -B $build -DBUILD_TESTING=ON
cmake.exe --build $build --target wani wani_vm_tests wani_sandbox_tests -j 4
ctest.exe --test-dir $build -R '^(native_virtual_memory|worker_sandbox|worker_dependencies)$' --output-on-failure
```

The first VM-test build showed a UNC warning inside Visual Studio's generated
shell setup, despite PowerShell's Windows-local location. PowerShell location
and the process directory are distinct. Subsequent builds set
`[Environment]::CurrentDirectory = 'C:\Temp'` before invoking
`& (Join-Path $installationPath 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64`,
then set both directories to the Windows source tree. The warning is gone.

The first command used to stop the duplicate baseline matched its own inline
PowerShell command text as well. The guard rejected both matches before
stopping any process. The filter was:

```powershell
Get-CimInstance Win32_Process -Filter "Name = 'pwsh.exe'" | Where-Object {
    $_.CommandLine -like '*Win32Wasmify\integration\test-wani.ps1*' -and $_.CommandLine -like '*-TimeoutMs 900000*'
}
```

Adding `-match '\s-File\s'` selected only the script runner. Its process tree
and temporary run directory were then removed. No runtime input or project
source was removed.
