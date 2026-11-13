# Implementation verification notes

## Broker and worker integration

The Windows x64 build runs the file-authority integration test and a real CLI/worker test with compiled wasm32 guests. The end-to-end test transforms both a five-byte binary input and a 200,003-byte reproducible input, verifies every output byte, rejects overwrites, exercises handle lifetime and rights, and checks the specific errors for invalid guest memory and exhausted gas.

Issues resolved during this stage:

- `cmake.exe --build build -j 4` found a duplicate `NtCreateFile` declaration with different linkage and missing declarations for `NtReadFile` and `NtWriteFile`. The broker now uses the SDK's existing declaration and declares only the missing functions.
- The same build initially linked the native worker against C++ exception support and emitted inconsistent CRT linkage warnings. The native worker and engine use static CRT declaration mode without linking CRT startup; exceptions are enabled explicitly only for the broker and its tests.
- Source inspection found that the earlier experiment freed a module after failed `m3_LoadModule`, although the pinned engine takes ownership on both success and failure. The experiment and runtime now follow that ownership contract.
- `ctest.exe --test-dir build --output-on-failure` exposed a gas-budget failure on the larger binary transformation. Configurable limits and a larger default let this workload run while the infinite-loop test independently selects a small budget and requires the specific gas-exhaustion diagnostic.
- `cmake.exe --build build -j 4` sometimes reported no work after source changes copied from WSL. Staged source timestamps were older than the Windows objects. Refreshing the Windows-local source timestamps forced the affected files to rebuild. The succeeding test results came from the rebuilt sources.

The required Visual Studio initialization and CMake/Ninja build still invoke `cmd.exe` internally. This is the previously reported conflict with a literal prohibition on all CMD execution; commands issued directly use PowerShell 7 and Windows-local paths.

## Lifecycle and packaging

The launcher now disables handle inheritance and duplicates only the two channel handles into the suspended worker. A worker owner terminates and waits for the process on exceptions. Deadline cancellation repeats until the broker stops, covering cancellation between requests. The runtime tests check the deadline diagnostic independently from gas exhaustion.

Filesystem tests create NTFS junctions without relying on symbolic-link privileges. Both read and write traversal are rejected. A concurrent test swaps a valid directory and a junction at the same guest path and requires real swaps while checking that successful reads stay inside the grant. Lifecycle tests kill a worker, verify the broker reports failure, verify a separate session survives, then kill that broker and verify its worker exits.

The Windows build script validates the pinned engine checkout, builds, and runs four passing test suites. CMake installation and CPack produce a ZIP containing the executables, example source/module, guest header, documentation, and licenses.

Two tooling errors were corrected during packaging:

- An `apply_patch` request tried to delete and add `README.md` in one patch. The tool rejected the patch before applying it. The rewrite was applied separately.
- The staging invocation `pwsh.exe -WorkingDirectory 'C:\Windows\Temp' -CommandWithArgs '<staging script>'` omitted its final source-path argument. Its command `Copy-Item -LiteralPath (Join-Path $args[0] $name) -Destination $work -Recurse -Force` failed because `$args[0]` was null. Appending the calculated WSL source path fixed the boundary-copy invocation.

## Stack protection and unprivileged execution

Stack-cookie tests cover both a matching cookie and a changed cookie, requiring the exact fast-fail exit for the latter. The complete runtime also passes with stack-protected worker and engine code and a broker-generated random cookie. Malformed modules, unknown imports, and memory growth at and above the configured bound are covered by integration tests.

The unprivileged test launches the runtime under medium integrity with administrator membership disabled and no enabled privileges except directory traversal. The file-transform workload passes under that token. This is token-authority validation, not a separate-account installation test.

Resolved issues:

- `ctest.exe --test-dir $BuildDirectory --output-on-failure` exposed a harness path bug: `Join-Path $BuildDirectory $Module` prepended the build directory to absolute corpus paths. The harness now preserves fully qualified paths. Malformed modules then reached the parser and were rejected.
- `cmake.exe --build $BuildDirectory -j 4` exposed required native stack-protection helpers (`__report_rangecheckfailure` and `__GSHandlerCheck`). The worker implements fail-fast behavior for those terminal conditions. MSVC rejected a C++ `/GL` definition of its predefined `__GSHandlerCheck` helper; the small handler is now assembly, alongside the cookie comparison.
- The unprivileged test initially lacked `<string>` and used an ANSI privilege-name macro with `LookupPrivilegeValueW`; explicit headers and a wide string fixed the compilation errors.
- The token test initially failed `SetTokenInformation` with access denied because the source token handle lacked `TOKEN_ADJUST_DEFAULT`. After adding that access, pipe creation exposed the test token's inherited administrator-oriented default DACL. A user-owned default DACL and owner corrected the fixture without granting administrator membership or privileges to the runtime.

## Final verification

The native launcher now uses `NtCreateUserProcess` with the job-list creation attribute. Job membership is atomic with creation, removing the suspended-orphan window. All six suites passed from a new Windows-local build directory. Lifecycle coverage also interrupts twelve launches at delays from zero to twenty milliseconds.

The benchmark builds the same transform as native code and WASM, keeps file policy equal, and measures complete process-tree peak commit and session time. Its output oracle uses a separately constructed byte-translation table.

Additional issues resolved:

- `cat tests/lifecycle.ps1` used a guessed name. The existing file is `tests/process-lifecycle.ps1`.
- The first benchmark appeared to stall. A byte-validation loop was initially suspected, and the oracle was moved to compiled C# through PowerShell's built-in `Add-Type`. The actual delay persisted: `foreach ($size in @(0, 4096, 8 * 1024 * 1024))` repeated the entire array through PowerShell operator precedence. Parenthesizing `(8 * 1024 * 1024)` restored the intended three sizes. The interrupted runs' temporary directories were removed.
- The process-discovery command `pwsh.exe -WorkingDirectory 'C:\Windows\Temp' -CommandWithArgs '$p = @(Get-CimInstance Win32_Process -Filter "Name = ''pwsh.exe''" | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like "*benchmark.csv*" }); foreach ($entry in $p) { "STOP_BENCHMARK=$($entry.ProcessId)"; Stop-Process -Id $entry.ProcessId }'` lost the WQL string quotes at the Bash boundary. Selecting `Win32_Process` and filtering its properties in PowerShell corrected the query.
- A combined documentation patch used an incomplete context line and was rejected without changes. The verification document was added in a separate patch.

The corrected benchmark completed all 42 measured runs and verified every output. The 8 MiB median was 100.558 ms for WANI and 25.9381 ms for native execution. Peak job commit for WANI was approximately 10.55 MiB. Raw results are retained with the six-suite CTest report under `docs/evidence/`.

A second documentation patch also used a partial context line and was rejected atomically. It was reapplied with exact context. These patch failures did not change runtime code.

## Win32 integration work

The active delivery scope now includes an ordinary Win32 C application compiled to WASM. `docs/win32-integration.md` records acceptance gates and semantic boundary checks. WINE is pinned as a read-only submodule at `7384c8babcaa411a0014bf223068a633d7bfa899`. The new application uses Windows headers and file APIs without WANI-specific calls.

Initial build findings:

- `cat experiments/CMakeLists.txt` used a nonexistent path; the existing experiment CMake file is `experiments/nt-worker/CMakeLists.txt`.
- `clang.exe --target=wasm32 -O2 -ffreestanding -fshort-wchar -D__i386__ -D_WIN32 -D__WINESRC__ ... -c generated/wine-file.c` failed to find `string.h`. Explicit `--sysroot=<WASI SDK>/share/wasi-sysroot` resolves the SDK header lookup.
- Trying `--target=wasm32-wasi` emitted a deprecation warning. The current SDK target name is `wasm32-wasip1`. Compilation uses SDK headers; the final link must still prohibit WASI imports.
- Defining `__i386__` to select WINE's 32-bit structures exposed unsupported calling conventions and x86 inline assembly (`st` register and `c` constraint). Diagnostic suppression isolated seven compiler errors, but does not resolve the architecture mismatch. A wasm32-specific header patch is required before integration can proceed.
- WINE's old-version branches still require declarations of `wcsncmp` and `wcsnicmp` during parsing even when `GetVersion()` folds to NT behavior. These declarations will be supplied by the guest compile adapter.

The Win32 goal remains active. No executable Win32-on-WANI result has been claimed at this stage.

## First Win32 execution

Selected unchanged WINE `CreateFileW`, `ReadFile`, and `WriteFile` functions now compile to wasm32 with a generated header overlay. The read-only submodule remains unchanged. The header patch declares an opaque guest context, excludes native unwind declarations, provides a guest TEB accessor declaration, and maps fast-fail to a WASM trap.

The application and API test both passed as MSVC native executables and WANI guests. Checks include EOF translation, file positions, error/count results, invalid handles, existing output, UTF-16 supplementary filenames, and a 131,077-byte write split across broker transfers. Every output byte matched the native reference and the independently checked expected content.

Issues resolved in this stage:

- The first explicit wasm32 header compile exposed native unwind types. The overlay excludes native unwind APIs on wasm32 instead of selecting an x86 CPU ABI.
- `build-win32.ps1` initially found duplicate `GetLastError`/`SetLastError` definitions because WINE internal headers provide inline TEB access. Internal WINE code now uses its TEB layout; external guest code gets ordinary exported functions. A compile-time check validates the last-error offset.
- The `RtlDosPathNameToNtPathName_U` declaration uses `CURDIR*` in the pinned WINE headers. The adapter was corrected to that exact signature.
- `Launch-VsDevShell.ps1 -Arch amd64 -HostArch amd64` again reported an inherited WSL UNC process directory in the ad hoc native reference build. The build succeeded after changing to the Windows build directory. The integrated build must set `[Environment]::CurrentDirectory` before toolchain initialization, as the main build script already does.

The normal CMake build now includes native and WASM Win32 applications. All seven suites passed after integration (7.17 seconds on the validation host).

Two integrated-build errors were resolved:

- `build-win32.ps1` used `$internal = if (...) { @('-D__WINESRC__') } else { @() }`. PowerShell unwrapped the single-element result into a string and native splatting passed individual characters to Clang. Initializing an array and assigning the array inside the conditional fixes the argument shape.
- Separating application headers from WINE's internal `__WINESRC__` mode exposed optional Winsock/WASI type collisions and a missing generated `wtypes.h`. The guest compiler now defines `WIN32_LEAN_AND_MEAN`, limiting the public umbrella header to the implemented base API scope. Internal WINE files retain their own compilation mode.

## Win32 SDK delivery

WANI 0.2.0 supplies a reusable guest archive, patched WINE headers, and `compile-win32.ps1` for one or more C files. The source package includes original WINE headers and the complete selected translation unit, adapter sources, patch, build scripts, example sources, and LGPL notice. The dependency checkout remains unmodified.

A clean Windows-local build against the verified WINE revision passed eight suites, including Win32 execution under a restricted medium-integrity token. Win32 comparisons now cover independent file positions and large reads as well as writes. Policy tests cover stale handles, overwrite/delete/overlapped refusal, malformed surrogate pairs, and a real file at the exact 4096-byte path boundary followed by 4097-byte rejection.

The extracted ZIP compiled a new two-file Win32 application, ran it, rebuilt the guest archive entirely from packaged source, relinked and ran the same application, then ran the packaged Win32 example. The negative compiler check deliberately produced `wasm-ld: undefined symbol: Sleep` and verified that the pre-existing module stayed unchanged. This diagnostic is an expected test result.

During the SDK audit, relative output path resolution was changed from .NET's process current directory to PowerShell's current provider directory. The compiler now preserves existing outputs on compile/link failure by publishing only a successfully linked temporary module. Native build commands continue to use Windows-local working directories; no new environment failures occurred in the clean build.

## General command-line interface

Added bounded UTF-8 argument transport with an explicit `--` separator, guest argument imports, standard output/error writes through the broker, Win32 standard-stream handles, and separate application/worker completion status. The C startup supports both standard main signatures through Clang wasm entry symbols. Added generic argument and command-line tests; no checksum utility source is stored in the repository.

Resolved issues:

- `cmake.exe --build $BuildDirectory -j 4` failed to link the argument test because its 64 KiB argument buffer plus the default stack exceeded the previous 128 KiB initial memory by 32 bytes. The generic freestanding guest target now starts with three WASM pages; memory-limit integration tests continue to pass.
- `llvm-nm.exe "$work\uppercase.o"` targeted an application object that the SDK compiler removes after linking. A separate Windows-local compiler probe established the standard main symbols (`__main_void` and `__main_argc_argv`). Probe source remains outside the repository.

The current development transport requires matching broker and worker builds. Existing 0.2 release archives have not yet been replaced. External utility comparison and package checks remain outstanding.

## Command-line application validation

An external standalone CRC32 utility now builds with MSVC and the unmodified general guest compiler command. Source, native executable, WASM module, and comparison harness are held in Windows temporary storage outside the repository. Both builds use ordinary C and Win32 APIs. Nine input cases and two error scenarios match on stdout, stderr, and exit code. Checksums independently match .NET gzip CRC32 results. The comparison also passed under WANI's default execution limits.

General stream tests pass for the shared stdout/stderr quota, stream closure, broken pipes, and session cancellation while stdout is blocked. Exact argument-count and encoded-byte limits pass, with one-over-limit rejection. The broker file-ID allocator now excludes the high guest pseudo-handle range, preventing eventual collisions with standard-stream handles.

The SDK compiler now rejects missing or multiple standard main entry points before linking. This closes a weakness introduced by weak startup entry symbols, which otherwise allowed a no-main module to link and trap only at execution. Existing output modules remain unchanged on compilation failure.

No new environment or command failures occurred during external utility validation. Deliberate quota, broken-pipe, argument-overflow, and unsupported-symbol failures are test cases, not bypassed errors. The existing Visual Studio/CMake internal CMD invocation conflict remains as previously documented.

Release 0.3.0 verification completed: a new `build-release-03` directory passed all eleven CTest suites. The extracted ZIP passed source rebuild, relinking, ordinary main(argc, argv), binary stdout, separate stderr, and exit-code checks. Unsupported `Sleep` and missing-main cases were rejected without replacing existing output. The external utility comparison passed again against this final build with default runtime limits. The 9.9 MiB ZIP contains the general SDK and test source needed for rebuilding, and no checksum utility source or binary.

## Remove ZIP packaging from the build

Removed CPack configuration and the archive command from the build instructions. The SDK delivery test is now `tests/installed-sdk.ps1` and accepts `-InstallDirectory`, operating directly on `cmake --install` output.

The first verification command, `cmake.exe --build "$work\build-release-03" --target help`, still listed packaging targets because the existing build directory retained generated `CPackConfig.cmake` and `CPackSourceConfig.cmake` files. Removing these generated files and reconfiguring removes the stale targets. Fresh build directories do not contain those files.

## Remove installation from development

Removed all WANI CMake install rules and disabled installation-rule generation. Run instructions and the SDK compiler default now use build-directory outputs. Replaced `tests/installed-sdk.ps1` with `tests/sdk.ps1 -BuildDirectory`, preserving compilation, execution, and negative-link checks directly against the build.

Validation reconfigured the existing Windows-local build, verified that no install targets are exposed, and passed the SDK build-output checks. No installation command was run. The unsupported `Sleep` linker diagnostic remains an expected negative test. No new tooling errors occurred.

## Final MVP audit

Registered the existing SDK integration test with CTest and completed a fresh
Windows-local build. All twelve suites passed. The external CRC32 application
was rebuilt with the current SDK; nine data cases and two error cases passed
against the current runtime and independent checksum oracle. Current evidence
is stored in `docs/evidence`. The ABI reference now lists the argument and
standard-stream imports as well as the file imports.

Issues encountered and resolved during this audit:

- `git log -4 --oneline` reported that the main branch has no commits. The
  repository already has Git metadata; the audit used the current worktree.
- A documentation patch used a partial paragraph as its match context and
  was rejected. Reapplying it with exact context completed the update.
- The required Visual Studio and CMake toolchain uses CMD internally. Native
  commands were issued through PowerShell with Windows-local working paths,
  following the required build procedure. The conflict with a literal ban on
  all CMD execution remains as recorded above.

## Complete WINE compilation and NT file coverage

Removed function extraction. `prepare-wine.ps1` copies the complete pinned
`kernelbase/file.c` and its internal header. WIDL 11.12 generates the required
COM headers from pinned IDL sources. Clang compiles the complete translation
unit, and the linker removes unreachable functions. The generated source was
byte-identical to the pinned source, and the object contained `FindClose`,
`GetFileInformationByHandleEx`, and `SetFilePointerEx`.

Expanded the implemented guest NT file API count from four to eleven. Added
open, metadata, positioning, resize, and flush behavior, including direct NT
offsets and append. `NtQueryDirectoryFile` is an error adapter and is excluded
from the count. The coverage and restrictions are listed in `nt-coverage.md`.

A new Windows-local `wani-full-wine/build` build passed all twelve suites.
After the final zero-length I/O correction, the affected native and WASM tests
were rebuilt and all twelve suites passed again. Direct NTDLL and Win32 native
comparisons cover the expanded contract. Broker tests check resize authority,
exact quotas, and attempts to refund consumed quota by shrinking. The metadata
import is tested for invalid guest memory and error-result preservation.

Issues resolved:

- `cmake.exe --build $BuildDirectory -j 4` exposed missing WINE-generated COM
  headers (`objidlbase.h`, `propidl.h`, and related types). WIDL generation and
  `COM_NO_WINDOWS_H` supply the required declarations without importing an
  unrelated native platform header set.
- The same command exposed native unwind declarations, missing UTF-16 CRT
  declarations, a missing `stdarg.h`, and a missing `winioctl.h`. The explicit
  wasm32 header patch, platform preinclude, and correct includes resolve them.
- The same command found missing host NT declarations, const-signature
  mismatches, and retained references to directory queries and memory
  primitives. The broker now declares the SDK-omitted NT functions; the guest
  uses exact WINE signatures, explicit unsupported-directory status, and
  freestanding memory functions.
- The direct NT comparison test initially redefined SDK status macros and used
  an `Attributes` macro that collided with an `OBJECT_ATTRIBUTES` field. Test
  constants and API aliases now use distinct names.
- `cmake.exe --build $BuildDirectory -j 4` reported no work after one boundary
  copy because source timestamps were older than Windows outputs. A fresh
  build directory established clean-build evidence. Later staged source edits
  had their Windows timestamps refreshed before rebuilding.
- An independent zero-length offset probe first used a .NET file handle, whose
  position behavior differed from the synchronous NT handle contract. Repeating
  it with an explicit `CreateFileW` synchronous handle showed that zero-byte
  reads preserve position. The adapter was corrected, and native/WASM tests
  now check zero-byte reads and writes with explicit offsets.
- The Bash command `perl -pi -e "s/\@\('streams', \"/\@('streams', \"/" /dev/null`
  was rejected because `/dev/null` is not a regular file. It changed no project
  file. The intended build-script change was applied to the actual file.
- A documentation patch contained an unrelated context line and was rejected.
  It was reapplied with the correct context.

Visual Studio and CMake still invoke CMD internally; all direct native commands
used PowerShell and Windows-local directories. This follows the required
Windows toolchain procedure despite the literal all-CMD prohibition.

## Directory enumeration

Added directory handles under both grants and brokered `NtQueryDirectoryFile`
for four NT record classes. Each open has an independent host cursor; native NT
supplies wildcard, restart, continuation, and buffer-boundary behavior.
Directory handles retain ancestor handles without delete sharing. Reparse-point
metadata can be listed, but opening through reparse points remains denied.

WINE's complete file translation unit now provides `FindFirstFileW`,
`FindFirstFileExW`, `FindNextFileW`, and `FindClose`. A small checked-in source
patch checks critical-section initialization failure and replaces the native
SEH cleanup guard with WASM heap-ownership validation. Guest support includes
owned path buffers, a reusable page-backed free-list heap, and single-threaded
recursive critical sections.

The new directory suite compares native and guest searches over 305 entries,
including Unicode, exact names, case-insensitive wildcard matches, nested and
empty directories, and a binary scanner with an independent filesystem oracle.
Direct NT traces compare statuses, counts, and names for four record classes,
fourteen buffer capacities, continuation, restart, and captured masks.
Structured random interleaving checks live searches and non-FIFO allocation
release. A one-MiB guest checks heap exhaustion and recovery. Policy and runtime
checks cover reparse traversal, invalid handles, overlapping query buffers,
invalid guest memory, cursor independence, malformed masks, and rename denial.

All thirteen suites passed on the Windows-local `wani-directory/build` build.
The final run took 14.79 seconds; the report is saved in
`docs/evidence/runtime-tests.xml`. The WINE submodule remains unmodified.

Issues resolved:

- `cmake.exe --build $BuildDirectory -j 4` reported a duplicate `lstrlenW`
  definition. WINE already supplies the inline helper in its internal headers;
  removing the redundant guest definition fixed the build.
- `ctest.exe --test-dir $BuildDirectory --output-on-failure` exposed
  `System.Threading.Tasks.VoidTaskResult` in the PowerShell scanner byte stream.
  Assigning the `CopyToAsync` await result to `$null` keeps the function's output
  limited to the captured bytes.

The required Visual Studio/CMake procedure continues to invoke CMD internally.
All direct native commands used PowerShell with Windows-local working paths;
this retains the previously documented conflict with the literal CMD ban.
