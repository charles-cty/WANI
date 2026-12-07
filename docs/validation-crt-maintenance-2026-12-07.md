# Wine CRT patch maintenance validation

The refactored Windows Release build passed all 23 CTest suites in 65.17 seconds.
Both WSL SDK widths rebuilt, linked the current CRT fixture with the single
`wani-win32.a`, passed Wasm validation and executed successfully on Windows.
The default WSL SDK installations were updated. Wine's source submodule remains
unchanged.

## Patch changes

| Measure | Original CRT patch | Current CRT patches |
| --- | --- | --- |
| Patch text lines, including metadata and context | 404 | 178 |
| Hunks | 37 | 13 |
| Wine files changed | 10 | 7 |
| Added / removed lines | 96 / 15 | 54 / 1 |

The platform patch changes three files at six function boundaries. Thread
creation, termination and error reporting live in WANI. Wine retains its lazy
thread-data allocation, `_endthread` handle closure, heap, locks and onexit
algorithms. `DllMain` is renamed only when compiling its translation unit.

The varargs patch changes four files. Its discriminator is declared in Wine's
internal CRT header. The patch has no dependency on a WANI constant or service.

Byte comparisons against the pinned Wine source confirmed that both generated
SDK trees leave `include/wine/debug.h`, `dlls/msvcrt/data.c`,
`dlls/msvcrt/errno.c` and `dlls/msvcrt/except.c` unchanged. Logging policy lives
in the WANI preinclude; version queries use the SDK; native raises use the SDK
trap boundary. The source manifest excludes the native exception translation
unit explicitly. A small Wine-derived adapter supplies explicit C signals.

The [patch guide](../patches/wine/README.md) records ownership, update checks
and removal conditions. Clean application to a later Wine revision still
requires semantic review; this run validates the current pinned revision.

## Checks

The full suite includes both SDK widths, Win32/NT comparisons, constructors,
allocation, I/O, locale, threads, memory, worker sandbox and NTDLL-only imports.
The CRT fixture now also checks:

- Version query size boundaries, unchanged output on invalid size, basic and
  extended records, and agreement with the packed version value.
- Explicit signal delivery, ignored signals, SIGTERM handler reset and default
  termination in independent processes.
- Guest SIGILL context clearing and restoration, invalid selectors and Wine's
  existing handler-reset rule.

The existing tests retain concurrent errno checks, joinable and automatically
closed CRT threads, normal return, `exit`, immediate exit and long-double varargs.
The final source change was in the signal test's native comparison; production
code passed both SDK builds before the final full CTest run.

Logs and XML are retained under `out/crt-maintenance/evidence`. Windows build
artifacts are in `C:\My\Temp\wani-mounts`. Temporary SDK trees and probes were
removed after the final checks; the installed SDKs and Windows build remain.

## Resolved issues

The SDK builds initially exposed a missing `<float.h>` include for
`_FPE_EXPLICITGEN`, then a header dependency from `<process.h>` in the common
hook header. Wine's public startup declarations use enum parameters while
`data.c` defines them with `int`, so including that public header in all CRT
units caused conflicting declarations. The hook header now declares only its
required callback signatures. The thread and signal adapters include their
own public headers.

The commands that exposed those compiler errors were:

```sh
bash scripts/build-sdk.sh 32 out/crt-maintenance/sdk32
bash scripts/build-sdk.sh 64 out/crt-maintenance/sdk64
```

Removing the old constant `GetVersion` preinclude exposed Wine's Win9x-only
branches and their unsupported native exception and Win16 loader dependencies.
The failure appeared during this link:

```sh
wasm-ld -m wasm32 --no-entry --export=wani_main --export=__wasm_call_ctors --shared-memory --import-memory=wani_v6,memory --export-memory --export-table --export=__stack_pointer --export=__wasm_init_tls --export=__tls_size --export=__tls_align --export-if-defined=wani_thread_start --global-base=65536 --max-memory=268435456 -z stack-size=65536 --why-extract=out/crt-maintenance/why.tsv out/crt-maintenance/crt32.o out/crt-maintenance/sdk32/lib/wani-win32.a -o out/crt-maintenance/crt32.wasm
```

Version constants now have one definition in `guest/version.h`. Both the public
SDK query implementation and Wine's compile-time NT contract use it. `data.c`
continues to use its original `GetVersionExW` call.

The first new native signal test assumed `signal(SIGILL, SIG_DFL)` would return
`SIG_DFL` after a handled `raise(SIGILL)`. This UCRT returned a pointer that
matched neither `SIG_DFL` nor the installed handler. A temporary diagnostic
confirmed that value. A repeated SIGILL raise also terminated the native
fixture with `0xc0000005`. The shared reset test now uses SIGTERM and verifies
observable process termination. The guest-only SIGILL checks preserve the
previous Wine semantics. This avoids using native SIGILL reset behavior as an
oracle for this refactor.

The temporary native diagnostic initially used Wine's `__sighandler_t`, which
the MSVC headers do not define. It was corrected to an explicit C function
pointer and removed after inspection. These failures appeared through:

```powershell
& .\build.ps1 -Targets crt-native
& .\source\tests\crt.ps1 -BuildDirectory .\build
ctest.exe --test-dir .\build -R "^c_runtime$" --output-on-failure
```

One documentation patch had stale context and was reapplied with exact lines.
`git diff --check` and Bash syntax checks pass. No dependency installation or
network workaround was needed.

Windows commands used the PowerShell skill, Windows-local sources and working
directories. UNC paths were used only to copy artifacts across the WSL boundary.
Visual Studio initialization and CMake/Ninja internally invoke CMD, as recorded
in build output. The prescribed Windows build procedure was retained despite
the blanket user instruction against CMD. No agent command directly invoked
`cmd.exe`. Existing Rust import-library linker-output warnings did not affect
the checks.
