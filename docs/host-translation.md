# Host-compiled code modules

Applications can import `wani_v5.translate(context, request, bytes) -> i32`.
Addresses use the application memory width. The request is a bounded byte string
with a maximum of 32768 bytes. Win32Wasmify defines the request contents and
instruction guard semantics. WANI treats those contents as compiler input.

The broker requires three launcher options: `--translator`,
`--translation-model`, and `--translation-cache`. Each identifies a Windows-local
path. The translator must be a native Windows executable. Its tools inherit the
broker environment. The broker starts `serve-binary MODEL CACHE PROFILE` once
per session. Requests and responses use a little-endian u32 length followed by
JSON request bytes or Wasm response bytes. The process retains its parsed model
between requests. Diagnostics use stderr. The compiler job permits 16 processes
with a 4 GiB aggregate memory limit and the session timeout. Closing the job
terminates its process tree.

The broker precompiles the code module with the same engine configuration as
the application. Transport version 10 carries the Wasm allocation header and
trusted precompiled artifact to the worker in bounded chunks. The worker does
not parse model IR or invoke a compiler.

## Registration ABI

The application exports `memory`, `__indirect_function_table`, `__stack_pointer`,
`w32w_current_pc(context)`, `w32w_application_abi()` and
`w32w_reserve(bytes, alignment)`. Its allocator returns zeroed storage which
remains live for the session. The indirect table must be growable.

A code module uses the Wasm `dylink.0` allocation header. It imports application
memory from `wani_v5.memory`, the shared table and stack pointer from `env`,
and immutable `env.__memory_base` and `env.__table_base` globals. Base globals
use the corresponding memory/table index width. The loader reserves data and
table storage, instantiates, compares `w32w_code_abi()` with the application,
applies data relocations and runs constructors.

`w32w_code_enter(context, address)` returns zero after execution, one on a
validity miss before effects, and an application-defined error status otherwise.
A validity miss compiles a new module from the current state. Other statuses
return to the application. PC caches retain guarded variants; every cached entry checks its
own validity. Returning to earlier bytes reuses the matching compiled variant. Instances and their allocations remain alive for the store.
`w32w_code_count() -> i32` returns 1 through 16. Each
`w32w_code_address(index: i32) -> i64` identifies an entry provided by the module.
After initialization, the worker registers the module at all listed addresses.
An address can retain multiple guarded variants. Each entry guard covers its
own code bytes and decode context. Compile-time trace mode is part of the
application ABI; it must match newly compiled code modules.
The store permits 1024 instances and 65536 table elements.

Native64 request reads use `WaniAddressSpace::read`. Standard Wasm requests use
linear memory. WANI native windows can contain inaccessible pages, so the
standard Wasmtime memory-slice API cannot implement native request reads.

## Validation

Win32Wasmify provides the end-to-end instruction and PE fixtures. They compare
register and memory effects with the formal model and exercise code mutation,
overlapping streams, code-module relocation, cache reuse and memory faults.
Use its Windows test runner with the three translation options. Build both
repositories before changing the broker transport or code-module ABI.
