# Machine model validation

Date: 2026-12-29. Host: Windows Server 2025 Datacenter x64, build 26100.
Host C++ compiler: MSVC 19.44.35229. PowerShell: 7.6.4.

## Build and test scope

The focused Windows build compiles the current broker, file adapter, text
service, native PAL, native PE worker, wasm32 worker, and wasm64 worker from
Windows-local source copies. It uses the existing Rust AOT libraries and
compiler from the same engine source revision. The native Wine package is
rebuilt from the pinned Wine revision and all current native patches.

Both static Wasm SDKs build with `scripts/build-sdk.sh`. The guest test objects
use the matching compiler ABI. In particular, wasm64 function-table indexes
must match the SDK's index width. `wasm-tools validate --features all` checks
the linked test modules before execution.

The focused harness runs these tests:

| Test | Result |
| --- | --- |
| Profile parser, writer, diff, validation | Pass |
| Host machine resolution and resource identity | Pass |
| Existing file authority tests | Pass |
| Existing mount namespace tests | Pass |
| Existing text-service Windows comparisons | Pass |
| Native PE machine guest and CLI | Pass |
| wasm32 machine guest and CLI | Pass |
| wasm64 machine guest and CLI | Pass |
| Existing wasm32 NT compatibility suite | Pass |
| Existing wasm64 NT compatibility suite | Fails at fixed low-address allocation |

The machine guest tests use the compatibility defaults first, then a Chinese
system locale, German user locale, Japanese UI language, UTC, scoped file
identity, and code pages 936 and 65001. They check current and annual time zone
queries, local-time conversion, and reopening a file through its volume GUID.

Additional checks pass:

- Linux C++17 profile tests with AddressSanitizer and UndefinedBehaviorSanitizer.
- Guest C compilation for wasm32, wasm64, and native x64.
- `tests/native-pe-inspector.py`: 11 tests.
- `tests/sdk-architecture.py`: shared source plans and native package identity.
- `sdk/native-pe.py --verify-package`: 3,645 bindings, zero issues.
- `git diff --check`.

This is a focused validation run, not a full repository CTest run.

## Existing regression failure

`tests/nt-compat.c` requests a mapping at address `0x03000000` for its PE32 token
adapter test. The wasm64 run cannot allocate that address and fails its
`CHECK(info)` assertion. An unchanged, previously built NT compatibility module
also fails this assertion with the previously built broker and worker.
The fixed-address failure remains outside this change.

## Resolved validation issues

The first temporary Windows harness used the dynamic MSVC runtime for the PAL.
The LPAC worker could not load that dependency. Rebuilding with the project's
static runtime setting resolves the loader failure. Windows-local working
directories also avoid the initial WSL UNC working-directory warning.

An old AOT compiler rejected the new modules. The matching compiler and Rust
worker libraries resolve that version mismatch. A mixed Clang/Zig wasm64
validation build also produced mismatched indirect-call index widths. Rebuilding
the changed units with the SDK's Zig compiler produces valid modules.

The native SDK build keeps its existing duplicate-symbol link warnings. The
adapter-first link uses the project's existing multiple-definition policy.
The strict C++ warnings for the new broker and machine code pass. The worker
retains its existing warning level.
