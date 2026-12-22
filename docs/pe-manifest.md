# PE export manifest

WANI publishes `pe-exports.json` with each PE SDK. Win32Wasmify consumes this
file to bind guest imports and construct synthetic DLL images.

## Compatibility fields

`schema_version` identifies the manifest format. A consumer must reject a
version that it does not support. Version 1 specifies the PE context in
`guest/pe.h`. The `address_bits` field gives the SDK pointer width. A wasm64
SDK can serve both PE widths.

`abi` identifies the exact export set, type layouts, adapter sources and API
set mapping. A package records this value and requires the same value from the
SDK used by the runtime.

`exports` contains the callable API records. Each record has a dense `id`, a
public name, a result kind, parameter kinds, calling convention, CRT domain and
DLL bindings. The `architectures` field on a binding lists the PE widths that
can use it. Each record includes its `behavior` and `dispatch` operation.
The `sdk` operation uses `wani_pe_invoke`. Other operations require an
executor service. A `local` behavior needs only that service. An `sdk`
behavior can also specify a hook that calls the SDK and updates guest state.
All aliases inherit the implementation's operation and use their own CRT domain.

`pe32_mode` is `supported`, `conditional` or `unsupported`. Conditional calls
can pass null for unconverted structures. The SDK enforces the parameter
plans at call time. See `restriction32` for the reason for each restriction.

`unavailable` contains bindings that are known to the SDK but cannot be used.
The record includes a reason that the loader can show to the user.

`api_sets` maps API-set DLL names to the WANI module that provides the binding.

## Evolution rules

WANI can add an export without a Win32Wasmify source change when the export uses
existing parameter kinds, layout plans, callback rules and result rules. The
SDK build regenerates the manifest and the dispatch table together.
Register each public module once in `guest/modules.inc`. The native module
table and the Wine specification reader both use that registry. Add a
`WANI_PE_LOCAL` entry for an executor service. Use `sdk_hooks` in
`sdk/pe/policy.json` when an SDK implementation needs an executor hook.

Use a new `schema_version` when a field changes meaning, a new parameter or
result kind is required, or dispatch requires a new bridge operation. Add a
consumer implementation before publishing that schema version.

An API that needs a callback, variable argument conversion, asynchronous
completion, PE32 structure conversion or host state must provide an explicit
adapter record. A C declaration alone does not describe these operations.

## Validation

The SDK build checks export names against Wine specifications and the linked
WANI archive. Each native DLL, name and architecture must have one PE
classification. A callable binding and a diagnostic for the same key conflict.
The build stops if a native binding is missing or has conflicting records.
Win32Wasmify checks the manifest schema, dense export IDs and its
parameter limit before it binds a PE image. The application package records the
manifest ABI and rejects a mismatched SDK at startup.
