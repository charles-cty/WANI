# Win32 NTAPI differential tests

Build one Win32 C or C++ workload as a native executable and a WANI guest.
Compare native Windows syscall returns with the return values from the NT
functions in the WANI Wine SDK. Also compare the application exit code,
standard streams, and the contents of output files.

## Run a case

Use an elevated x64 PowerShell 7.4 or later on Windows with DTrace enabled.
Install Visual Studio with x86 and x64 C++ tools, the Windows WASI SDK used
to build WANI, Rust 1.95 or later, and uv. Check that DTrace lists the
syscall probes with `dtrace.exe -ln 'syscall::Nt*:return'`.

[Build WANI](../../README.md#build-on-windows) in a Windows-local checkout.
Use the runtime and both Win32 SDKs from that build. Keep workload sources,
fixtures, and results on a Windows filesystem.

```powershell
$parameters = @{
    WasiSdk = 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
    Build = '.\build'
    Case = '.\tools\ntapi-diff\cases\memory.toml'
    Output = '.\out\memory32'
    AddressBits = 32
}
.\tools\ntapi-diff\run.ps1 @parameters
```

Use 32 for PE x86 under WoW64 and wasm32, or 64 for PE x64 and wasm64. The
output directory must be new. The default is three repetitions of each run
type. Use `-Repeats` and `-TimeoutSeconds` to change the count and timeout.

The cases cover file I/O, virtual memory, direct NT calls, an invalid handle
in a secondary thread, and a zero-length process information query.

## Add a case

A case is a TOML file. The only required key is `sources`. Each source file
can be C or C++. Paths in the case are relative to the case file.

```toml
sources = ["main.c", "reader.cpp"]
main = "argv"
arguments = ["input\\sample.bin", "output\\copy.bin"]
input = "fixtures"
text_streams = ["stdout"]

[environment]
CASE_MODE = "copy"
```

| Key | Meaning |
| --- | --- |
| `main` | `argv` for `int main(int, char**)` or `void` for `int main(void)` or C++ `int main()`. |
| `arguments` | Arguments after `argv[0]`. The two launchers supply different executable names. |
| `input` | Directory copied into `input` for each run. Refer to files through `input` and write new files under `output`. |
| `stdin` | File to redirect to standard input. With this key the launcher grants guest stdin access. |
| `environment` | Variables set on both sides. Native Windows inherits its standard environment. WANI receives only the declared variables. |
| `native_flags`, `guest_flags` | Additional compiler arguments, one per array element. |
| `native_libraries` | Additional MSVC linker inputs, such as `"bcrypt.lib"`. |
| `text_streams` | `"stdout"` or `"stderr"` streams for CRLF-to-LF conversion. |
| `ignore_streams` | Streams that contain intentionally variable output. |
| `ignore_ntapi` | Exact syscall names to omit from comparison. Raw trace records remain available. |

The harness builds single-process console workloads with a standard C main
signature. C++ code must link against the available WANI SDK and use
features that link without a C++ runtime. Exceptions, RTTI, and dynamic
global initialization require additional SDK support. Have each workload
return from main. Join its threads before returning. A missing scope marker, including one
caused by an explicit `ExitProcess`, produces a capture error.

Keep assertions for semantic output parameters in the workload. For example,
check whether a returned size satisfies the API contract and return a
distinct exit code on failure. This permits testing output parameters with
addresses, file names, or other machine-dependent values.

## Read the results

- `report.json` contains the verdict, NT return values as eight hexadecimal
  digits, and SHA-256 digests of the application output.
- `native-N/trace.txt` contains the DTrace records.
  `native-N/calls.json` gives the scope events in timestamp order and lists
  paired calls with their parent chain and events without a usable pair.
- `guest-N/stderr.bin` contains the guest trace and application stderr.
  `guest-N/calls.json` and `guest-N/application-stderr.bin` contain the
  decoded trace and the original application stderr, respectively.
- `guest-plain-N` holds the corresponding uninstrumented guest run.
- The result directory includes the linked native and guest binaries,
  the probe inventories, and the guest event ID map.

| Exit code | Result |
| --- | --- |
| 0 | The comparable NT returns and recorded application output matched. |
| 1 | A stable difference in an outer NT return value or observable application output. |
| 2 | A call-path, count, or nested-call difference, unstable results, incomplete pairing, no common trace evidence, or evidence that instrumentation altered the application result. |
| 3 | Build or capture error. |

The comparison uses the return sequence per API on the main thread and
the counts per API and return value across secondary threads. It disregards
thread IDs and interleaving between threads. Each report lists API names
observed on one side that have no probe in the other build. APIs that only
one side calls, and APIs with different call counts, require inspection
of the implementation paths. An application can use two different NT
functions to do the same operation.

## Probe discovery and scope

DTrace enables the Windows `syscall` provider with a wildcard for `Nt*`
and filters it to the native process. The guest instrumenter gets
candidate names from the WANI Win32 archive. It adds a wrapper for every
linked candidate with a 32-bit return, including calls through the Wasm
function table. A change to the probe list requires no hand-written probe
for a new API. Non-syscall guest functions with a matching signature may
appear as guest-only evidence.

Both sides capture NT entry and return events between entry to and return
from application main. The native scope uses two reserved invalid
`NtClose` handles. DTrace excludes the marker calls. The instrumented
guest sends SDK events from inside the worker over the broker stderr stream.

The report uses paired outer calls for `ntapi` and compares all paired
calls in `ntapi_all_depths`. A difference confined to the all-depth view
can reflect a different implementation or a real behavior difference.
For example, Windows can make token calls during `NtReadFile`. Depth
shows the order of the events. It does not identify kernel work or tell
whether an application callback made the nested call. Use the parent
chains in `calls.json` to examine these events. An outer match with evidence
of a nested difference yields `nested_difference`.

Native `NtContinue`, `NtContinueEx`, and `NtCallbackReturn` events are kept outside the pairing
stack because a context transfer can reach user code without returning
through the probe. In-flight calls and mismatched returns remain visible
as unpaired evidence. Unexpected unpaired events set `trace_incomplete`.
An incomplete trace can support inspection. A stable difference in program
output can still be reported.

The harness compares 32-bit return values and application output.
Raw pointers, handles, arguments, output buffer layouts, timestamps,
child processes, and user-mode ntdll functions without a syscall probe
are outside this comparison. A comparable return must pair with an entry
inside the scope. The WANI SDK and broker grants determine which workloads
can run.

## Non-invasive x64 PE I/O differential mode (`run-pe-diff.ps1`)

For unmodified x64 Windows PE binaries, `run-pe-diff.ps1` runs the exact same
executable directly on Windows and under `wani run-pe`, comparing inputs,
outputs, and `NTSTATUS` for every registered NTAPI and attempting to generate
minimized standalone reproducers:

1. **Registered NTAPI Schema (`registry.py` + `ntapi-policy.json`)**:
   Extracts every registered `Nt*` API from `guest/*.c` and `sdk/pe/exports.inc`
   using Clang AST + declarative semantic overlays, emitting both
   `ntapi-registry.json` and `src/host/windows/ntapi_trace_table.inc`.
   Rebuild after adding or changing NTAPIs:
   ```bash
   python3 tools/ntapi-diff/registry.py
   ```
2. **Native Windows Capture (`dtrace_gen.py` + `capture-pe-native.ps1`)**:
   Non-invasive two-pass `syscall::Nt*` DTrace capture — Pass 1 discovers hit
   APIs with zero `copyin`, Pass 2 generates sharded deep I/O `.d` scripts with
   bounded `copyin`/`tracemem`, status/async gating, and drop-retry scaling.
   Each shard also captures the observed handle creators, mutators, and closers
   in the same process. These dependency records support reproducer generation
   and are excluded from that shard's comparison counts. Handle mappings remain
   local to each shard. Raw calls with high pointer or handle values are kept;
   argument values alone cannot establish whether a call came from the kernel.
3. **WANI `run-pe` Capture (`--ntapi-trace PATH`)**:
   When enabled via CLI, the broker grants a write-only trace handle to the
   LPAC worker and `native_pe.cpp` wraps resolved `ntdll.dll` `Nt*`/`Zw*`
   exports with a W^X (`PAGE_EXECUTE_READ`) x64 trampoline (`ntapi_trace.cpp` +
   `ntapi_trace_thunk.asm`). Zero overhead when disabled.
4. **Semantic Diff, Reproducer Synthesis & Guaranteed Reports (`diff_pe.py`)**:
   Normalizes handles, paths, pointers, volatile fields, and Tier-2 `InfoClass`
   structs; slices causal handle/mutator chains into minimal `repro.c` +
   `repro.toml`, verifies and minimizes via `ddmin`, and always writes both
   `report.json` and `report.md` regardless of whether reproducer generation
   succeeds or fails.
   Calls observed on only one side yield `path_difference`. Changes in normalized
   I/O across repeats yield `inconclusive`. WANI traces require paired scope
   markers and no unexpected unpaired entry records to be complete. A final
   `NtTerminateProcess` entry needs no return record when the scope end confirms
   the same process, thread, and requested exit code.
   The PE scope ends when its entry point returns or the native PAL receives a
   process exit request. Standard streams and observed handle origins are kept
   distinct. Unresolved handles retain their raw value. Pending calls still
   compare inputs and return status; their output buffers are skipped.
   Capture retries replace the previous trace and reset the input and output
   directories. The input fixture must be separate from those directories.
   Output capture is bounded by the entry capacity, including zero.
   Reproducer synthesis reports unsupported
   buffers when input bytes are missing or a required allocation exceeds 64 KiB.

```powershell
.\tools\ntapi-diff\run-pe-diff.ps1 `
    -Build .\build `
    -Executable C:\work\target.exe `
    -Output .\out\pe-diff-target `
    -Repeats 2
```

Offline analysis from captured traces is also available on Linux or Windows:

```bash
python3 tools/ntapi-diff/diff_pe.py analyze \
    --native-trace native-shard-1.txt \
    --wani-trace wani-ntapi-trace.jsonl \
    --output ./out/offline-report
```
