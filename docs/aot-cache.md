# AOT preparation and reuse

`wani run` reads a Wasm module and prepares a local AOT artifact. The default
`auto` policy reuses an authenticated cache entry. A hit does not start
`wani-aot.exe`. `wani compile` prepares the same entry without starting a worker.
It compiles only when the entry is missing and stores the result in the local
cache. An existing valid entry is reused.

Guest child processes use the same policy and cache directory. Each launch
reads the child module through its mount authority and checks the module's
cache identity. With `require`, a missing or invalid child entry fails process
creation. With `auto`, the first launch prepares the entry and later launches
reuse it. Each child still starts in a separate worker with its assigned quotas.

```powershell
.\build\wani.exe compile .\program.wasm
.\build\wani.exe run .\program.wasm --mount 'C:\' $PWD --cwd 'C:\'
```

## Policies

Both commands accept these options:

| Option | Effect |
| --- | --- |
| `--cache auto` | Use an existing entry; compile and store a missing entry. Default. |
| `--cache require` | Require a valid entry. A miss is an error. Compilation is prohibited. |
| `--cache off` | Compile without reading or writing the cache. |
| `--cache-dir PATH` | Select a cache directory. |
| `--metrics PATH` | Write preparation and session metrics as JSON. The parent directory must exist. |

The default directory is `%LOCALAPPDATA%\WANI\aot-v1`. Entries remain until
removed. Stop cache users before deleting this directory to reclaim disk space.
Use a separate directory for an experiment. An authentication or I/O error is
reported to the caller. To rebuild a damaged cache, stop its users, delete the
cache directory, then run `wani compile` again. For a custom directory, pass the
same `--cache-dir` when preparing and running the module.

## Identity and protection

The SHA-256 cache key covers the complete Wasm bytes, the complete AOT compiler
executable, the cache schema and the WANI ABI namespace. A path rename preserves
identity. A module change or compiler rebuild changes identity, including changes
to embedded Wasmtime versions and compilation settings. The compiler file remains
open without write/delete sharing during lookup and compilation.

The address width and native artifact are sealed with Windows DPAPI in current-user
scope, with the cache key as additional entropy. Reads authenticate the complete
payload before the worker receives it. A payload copied under another module's key
fails authentication. The cache trusts programs running with the user's full
credentials, as it trusts the installed compiler. It is a local execution cache;
retain and distribute source Wasm for deployment to another host.

Writers use unique temporary files and atomic replacement within the cache
directory. A per-entry `.lock` file serializes publication across processes; the
operating system releases its byte-range lock when the publisher closes or exits.
Cache hits do not acquire it. Concurrent misses can compile more than once, but readers see a complete
entry. Failed compilation leaves the previous entry intact. Session arguments,
quotas and input files do not change compilation and are checked on every execution.

A hit still reads and hashes the module and the compiler and authenticates the
artifact. These costs belong to startup and remain visible in the benchmark.
The cache does not keep a worker or a guest instance alive.

## Metrics

Successful commands can write schema 1 JSON:

| Field | Meaning |
| --- | --- |
| `cache` | `hit`, `miss`, or `off` |
| `address_bits`, `artifact_bytes` | Selected module width and native artifact size |
| `module_ms` | Read the source Wasm |
| `prepare_ms` | Identity, lookup, authentication, compilation and publication as applicable |
| `compile_ms` | Compiler process round trip, including process startup and artifact transfer; zero on a hit |
| `worker_ms` | File authority setup, worker startup, initialization, guest work and completion wait; zero for `compile` |

`compile_ms` is contained in `prepare_ms`. Do not add them. `worker_ms` ends when
the worker exits; broker cleanup and metrics output are included only in external
process timing. Compile time does not include the C-to-Wasm build.

`aot_cache` integration tests cover cache policies, execution from a required
entry, module and compiler identity, both widths, tampering, payload substitution,
rebuilding after removal, and concurrent publication.
