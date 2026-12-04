# Runtime measurements

The benchmark compares `abi-benchmark.wasm` with a native build of the same
`benchmarks/abi-uppercase.c` source. The native executable calls the
file-authority implementation directly. The WASM benchmark calls the internal
WANI ABI to measure the combined cost of guest execution, runtime startup,
and the broker channel. Both use 16 KiB transfers and the same path policy
and NT file operations.

Run from a source checkout after the normal Windows build, from an initialized Visual Studio PowerShell:

```powershell
cmake.exe -S . -B build -DWANI_BUILD_BENCHMARKS=ON
cmake.exe --build build -j 4
.\scripts\benchmark.ps1 -BuildDirectory .\build -OutputFile .\out\benchmark.csv
```

Create the output CSV's parent directory first. The script uses reproducible binary data, checks every run's output by SHA-256 against an independent byte-translation table, warms each case once, then measures seven runs of each runtime in alternating order.

The zero-byte case measures process startup plus open/read/close and teardown. The 4 KiB case measures small-file completion latency. The 8 MiB case measures transformation throughput including startup. These are complete session times. Individual NT call latency and cold-disk performance require separate measurements.

The measurement executable starts the target in a job and queries peak job committed memory after exit. WANI's measurement includes both broker and worker through nested job membership. This metric is committed memory, not resident working set. Timing includes process creation through exit; output validation is outside the timed interval. File caches are warm, and output writes are buffered without a durability flush. There is no performance pass threshold at this stage.

## Recorded result

Measured on 2026-11-12 on the validated Windows Server 2025 x64 build 26100
host, using MSVC 19.44 Release builds. Values are medians of seven runs.
This baseline uses the earlier interpreter runtime.

| Input | Native time | WANI time | Native peak commit | WANI peak commit |
| --- | ---: | ---: | ---: | ---: |
| 0 bytes | 10.51 ms | 15.13 ms | 0.64 MiB | 10.55 MiB |
| 4 KiB | 10.50 ms | 15.14 ms | 0.65 MiB | 10.56 MiB |
| 8 MiB | 25.94 ms | 100.56 ms | 0.65 MiB | 10.55 MiB |

The 8 MiB case delivers 308.43 MiB/s natively and 79.56 MiB/s through WANI, including startup. WANI takes about 3.88 times the native elapsed time in this workload. The zero-byte case adds about 4.62 ms. The worker's committed 8 MiB native stack contributes to its memory cost.

Raw samples are in [benchmark.csv](evidence/benchmark.csv).
