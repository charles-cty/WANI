# Mount namespace and I/O validation

## Result

The Windows Release build passed all 21 CTest suites in 31.48 seconds,
including the performance contract, native/guest comparisons, both SDK widths,
mount routing, streams, threads, memory and sandbox tests. The
[CTest output](validation/mounts-ctest.txt) records that run.

The final mount-entry cleanup passed the mount and file-authority suites.
The mount suite includes 2,000 structured randomized comparisons against an
independent component-list reference. File workflows check same-point
replacement, missing lower files, prefix boundaries, handle-relative lookup,
permissions, shared sequential state, rename boundaries and enumeration identity.

Both WSL SDKs were rebuilt at their default installation directories.
Win32Wasmify passed 13 API, host-specialization, loader, lookup and TLS/startup
integration tests. Its PE32 and PE64 SDK execution workloads each ran twice
on Windows WANI. All four runs returned 13 and produced the expected asymmetric
`41 80 13` bytes in both copy outputs, including a nested SDK callback.
Application and runtime code modules were built with the same Windows Zig.

The Windows build and execution artifacts are under
`C:\My\Temp\wani-mounts`.

## Contract changes

- One internal function ABI, `wani_v6`, and broker transport version 12.
- Explicit mounts replace fixed input/output roots and reserved drives.
- Nested mount points must name existing directories in their parent mount.
- Files, directories and inherited streams share broker handles. Byte transfers
  have explicit positioning. Terminal text has separate operations.
- Open and reopen use independent option fields. Query domains share one import.
- UNC and registry providers remain future additions.

## Issues resolved during the work

- A previous Windows CMake cache referenced a removed Wine directory. A
  Windows-local sparse checkout of the pinned Wine commit replaced it.
- The old staged Wasmtime copy differed from the pinned source in its empty
  `memory.init` handling. An archive of the current submodule replaced the copy.
  The original out-of-bounds test then passed without changing engine semantics.
- WSL Zig was `0.17.0-dev.261+3d1fb4fac`; Windows Zig was `0.16.0`.
  Mixing their application and code modules produced `code-module ABI mismatch`.
  Building both with Windows Zig resolved it.
- Windows translator linking initially searched `C:\Programs\z3\bin` for
  `z3.lib`. Initializing MSVC and adding `C:\Programs\z3\lib` resolved it.
- SDK namespace startup originally used a 64 KiB stack buffer, equal to the
  default guest stack size. Allocating the actual startup size resolved the TLS
  corruption found by integration tests.
- Root separator handling, mount-anchor sharing, inherited stream duplication,
  mounted name prefixes, path-length expectations and decommitted-page query
  segmentation were corrected from integration failures. The VM fix preserves
  native reserved-region runs rather than splitting them by stale protection.
- The migration script was applied twice to some test initializers. Those tests
  were restored from Git and migrated once. Missing test filenames and broad
  output truncation were resolved by file discovery and targeted reads.

Shell mistakes and their original commands:

```text
git ls-files -z | tar --null -T - --exclude=third_party -cf /tmp/wani-mount-work/wani-source.tar
git.exe -C wine index-pack --stdin --fix-thin -o .\wine\.git\objects\pack\wani.idx < .\wine.pack
New-Item -ItemType Junction -Path .\source\third_party\wasmtime -Target .\wasmtime
```

Tar requires the exclusion before the input-list option. PowerShell has no
`<` input redirection; a pack file was copied and indexed directly. Junction
targets require absolute Windows paths. Windows commands were run from local
directories after setting both PowerShell and .NET current directories.

The supplied instructions refer to a `software` section that was absent, so
tools were located through Windows and WSL discovery. The prohibition on direct
`cmd.exe` invocation was observed. Visual Studio initialization and CMake/Ninja
internally invoke CMD; their build output includes those implementation calls.
The PowerShell skill also contains UNC script-launch examples; the user rule
takes precedence, so UNC paths were used only for boundary copies.
