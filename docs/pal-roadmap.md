# PAL development priorities

WANI supplies host resource operations while the guest SDK implements NT
records and Windows API behavior. The broker owns grants and resource limits.
The [runtime contract](runtime-design.md) describes the current services;
[NT coverage](nt-coverage.md) lists supported calls and parameter modes.

## Design constraints

Keep process policy and public guest state shared across execution backends.
Each backend supplies execution, memory access and register-context handling.
Use the same source and capability definitions when adding SDK functions.

Keep authority, object identity, atomic file mutations and quota reservations
in the broker. Add PAL services for distinct host capabilities, using bounded
buffers and fixed-width records. Keep guest record formatting in the SDK.

Compare changes with the fixtures in the [verification guide](verification.md)
and the [benchmark guide](benchmarks.md). Check startup, IPC, file transfers,
metadata, directory enumeration, threads and heap commitment. Rebuild SDKs
and applications together after incompatible internal ABI changes.

## Remaining work

| Area | Work and acceptance criteria |
| --- | --- |
| API coverage | Add supported parameter modes by workload. Check return values, output records and failure behavior against Windows. Keep capability diagnostics current. |
| Directory notifications | Add subscriptions with bounded queues, overflow handling, cancellation and close semantics. |
| Request concurrency | Permit independent requests on one worker connection while retaining request identity, write reservations and bounded queues. Test progress while another request remains pending. |
| Native images | Extend module search and reference lifetimes, runtime loading of static TLS modules, and C++ exception handling. Test loading, unloading, callbacks and code lifetime separately. |
| Memory | Keep Wasm32 linear-memory semantics distinct from native-address memory. Measure allocation, commitment, alias and reclamation changes under shared quota pressure. |
| Backend tests | Extend the existing backend matrix to more API families. Keep the Windows reference separate from WANI native coverage. |
| Host portability | Implement a minimal Linux file backend with the shared broker policy. Verify secure relative opens, metadata, directory batches and atomic mutations with the same core tests. |

Accept a reduced device description when it is consistent with supported
operations. Test application fallbacks for unavailable optional features.
