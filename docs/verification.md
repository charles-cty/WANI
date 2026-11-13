# Verification record

Validated on 2026-11-13 with Windows Server 2025 x64 build 26100, MSVC 19.44, PowerShell 7.6.4, and Windows WASI SDK 34. The engine revision is pinned in CMake and the build script. A new Windows-local build directory was used for the final build.

| Requirement | Implementation and evidence |
| --- | --- |
| Embedded wasm32 execution | `runtime`: real compiled integer guests, checked entry signature, malformed headers/sections, unknown imports |
| NT-only worker | `worker_dependencies`: only NTDLL imports, link-map checks; worker checks loaded modules before and after execution |
| Controlled host NT reuse | Broker uses relative `NtCreateFile`, `NtReadFile`, and `NtWriteFile`; ordinary host errors pass through as NTSTATUS |
| Versioned typed interface | `wani_v1`, explicit wasm32 pointers, unsigned offsets, owned copied request data, bounded sequenced records |
| File capabilities | `file_authority`: rights, stale handles, traversal, alternate streams, junctions, hard links, concurrent directory replacement |
| Memory and execution bounds | `runtime`: invalid pointers, exact memory-growth boundary, gas exhaustion, independent wall-clock timeout |
| Resource accounting | Handle count, cumulative writes and file extent checked in `file_authority`; worker has one-process and 512 MiB job limits |
| Session cleanup | `process_lifecycle`: worker death, broker death, independent session survival, twelve interrupted-startup cases; atomic job assignment removes the creation/assignment gap |
| Native hardening | `stack_cookie` checks valid and corrupted cookies; PE checks verify ASLR, DEP, and absence of writable executable sections |
| Execution without administrator authority | `unprivileged_runtime`: medium-integrity restricted token with administrator membership disabled |
| Win32 application | `win32_application`: native and WASM builds of identical sources; EOF, positions, errors, Unicode, large I/O, policy denial, exact path boundaries |
| Command-line interfaces | `arguments`, `commandline`, `streams`: native comparison, UTF-8 and size boundaries, binary stdout, separate stderr, exit values, quota, broken pipe, timeout |
| External application | Standalone CRC32 utility held outside this repository; nine data cases, two error cases, independent .NET CRC32 oracle, default resource limits |
| Guest SDK delivery | `guest_sdk`: build-output SDK compiles and runs a two-source application; unresolved APIs fail without replacing output |
| Restricted Win32 execution | `unprivileged_win32`: Win32 guest runs under the restricted medium-integrity token |
| Functional workload | `runtime`: binary transform checks all bytes in 5-byte and 200,003-byte cases; existing output remains unchanged on refusal |
| Performance baseline | Native and WASM builds of the same transform; verified outputs, full-session time, process-tree peak commit, warm-up and repeated runs |
| Windows delivery | Windows-local build and direct build-output execution |
| Complete WINE file translation unit | `prepare-wine.ps1` copies the full pinned source and applies reviewed header/source patches; no function extraction |
| Expanded NT file operations | `win32_application` compares file metadata, seek, resize, flush, direct NT offsets and append with native Windows; `file_authority` checks resize rights and quota boundaries |
| Directory enumeration | `directory`: native/WASM Win32 and direct NT comparisons, scanner oracle, Unicode, wildcard and buffer boundaries, restart, independent cursors, heap exhaustion/recovery, and reparse denial |

The thirteen CTest suites pass. Timing-based startup interruption supplements the atomic creation contract; it cannot force every kernel scheduling interleaving. The tests do not establish containment after a native engine escape. The engine, host adapters, and operator-selected grant roots are trusted. A read grant also permits an existing hard link in that directory; object identity outside the granted namespace is not tracked.

Supported execution remains single-threaded integer wasm32 on the validated Windows build. Full WINE integration, existing PE applications, floating point, threads, GUI, dynamic translation, replay, and process cloning require separate work. Restricted-token execution has been tested; installation under a separately provisioned account has not. There has been no independent security audit or broad Windows-version validation.

## Release 0.3.0 evidence

The CTest report is [runtime-tests.xml](evidence/runtime-tests.xml). Run `tests/sdk.ps1 -BuildDirectory <build> -WasiSdkDirectory <sdk>` to repeat SDK compilation, execution, and unresolved-API checks directly against build outputs. The benchmark samples describe the original low-level WANI file guest; they are not measurements of the Win32 adapter.

The final MVP audit used a fresh Windows-local `wani-mvp-audit/build` directory.
All twelve suites passed, including `guest_sdk`, which now runs in the normal
build. The external application was rebuilt against that SDK and checked
against the new runtime; its [result record](evidence/external-application.json)
reports nine data cases and two error cases. DBT remains outside the MVP scope.

The subsequent full-WINE build used a new `wani-full-wine/build` directory and
WIDL 11.12. It passed all twelve suites with the expanded file and NT comparisons.
The saved CTest report includes the final zero-byte offset regression checks.
The external CRC32 comparison was also repeated against this build. See
[NT coverage](nt-coverage.md) for the current supported contract.

The directory milestone used `wani-directory/build`. All thirteen suites passed
in the saved final run, including direct NT enumeration traces and native/WASM
scanner comparisons. Heap exhaustion, recovery, reparse denial, and guest
memory boundaries are covered. The external CRC32 result above is retained
from the preceding file-API milestone and was not rerun for directory support.
