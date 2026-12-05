# Heap benchmark evidence

Measured on 2026-12-05 using Windows Server 2025 x64 build 26100, Windows WASI
SDK 34 (Clang 23.1.0-rc3), and Release builds. Each directory contains all cycle
records in CSV form, a statistical summary, and environment/artifact metadata.

| Directory | Allocator | Guest | Budget | Samples |
| --- | --- | --- | ---: | ---: |
| [before-64m](before-64m/summary.csv) | `d0105be`, documentation head `1717915` | wasm64 | 64 MiB | 5 per scenario, 800 cycles |
| [after-64m](after-64m/summary.csv) | Bounded committed reuse cache | wasm64 | 64 MiB | 5 per scenario, 800 cycles |
| [after-32m](after-32m/summary.csv) | Bounded committed reuse cache | wasm64 | 32 MiB | 5 per scenario, 800 cycles |
| [wasm32-reference](wasm32-reference/summary.csv) | Same SDK source, standard linear memory | wasm32 | 64 MiB | 5 per selected scenario, 320 cycles |
| [vm-pool-64m](vm-pool-64m/summary.csv) | VM offer protocol and bounded Placeholder batch pool | wasm64 | 64 MiB | 5 per scenario, 800 cycles |

The before/after 64 MiB pair uses identical workload source. The metadata records
its digest and the actual SDK library, compiled module, and runtime digests.
The 32 MiB run measures budget sensitivity. The wasm32 run covers shrink, free,
single-block and small-block cases; it uses a different memory contract and is
not a before/after runtime comparison.

All 3,520 cycle totals and summary statistics were independently checked against
the runner's binary records. The retained CSV files contain the per-cycle timing,
commitment, failure counts and checksums. Binary records remain optional runner
outputs rather than repository fixtures. No timing threshold is used as a
correctness assertion.

The VM-pool run uses the same workload and machine as the preceding measurements.
It was measured later, rather than as an interleaved before/after experiment.
Its worker binary and VM source hashes were captured after the run with unchanged
artifacts; subsequent runner output includes those hashes directly.

See [heap reclamation](../../heap-reclamation.md) for workload definitions,
commands, policy limits and interpretation.
