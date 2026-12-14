# Host-compiled code modules

Applications can import `wani_v6.translate(context, request, bytes) -> i32`.
Addresses use the application memory width. The request is a bounded byte string
with a maximum of 32768 bytes. Win32Wasmify defines the request contents and
instruction guard semantics. WANI treats those contents as compiler input.

For a loose Wasm module, the broker requires three launcher options: `--translator`,
`--translation-model`, and `--translation-cache`. Each identifies a Windows-local
path. The translator must be a native Windows executable. Its tools inherit the
broker environment. The broker starts `serve-binary MODEL CACHE PROFILE` once
per session. Requests and responses use a little-endian u32 length followed by
JSON request bytes or Wasm response bytes. Image requests set the length's high
bit and carry a u32 UTF-8 basename length, the basename, and PE bytes, with a
256 MiB frame limit. The broker reads the image under the parent's mounts.
The compiler uses its matching embedded SDK and atomically publishes the
translated image cache. The process retains its parsed model
between requests. Diagnostics use stderr. The compiler job permits 16 processes
with a 4 GiB aggregate memory limit and the session timeout. Closing the job
terminates its process tree.

The broker precompiles the code module with the same engine configuration as
the application. Transport version 17 carries the Wasm allocation header and
trusted precompiled artifact to the worker in bounded chunks. The worker does
not parse model IR or invoke a compiler.

## Application packages

`wani run PACKAGE_DIRECTORY --mount GUEST HOST --cwd GUEST_DIRECTORY` accepts a
Win32Wasmify package directory. Format 2 includes `program.wasm`, `model.ir`,
`translator.exe`, `pe-exports.json`, the full `tools/zig/` distribution,
`tools/wasm-ld.exe`, `tools/wasm-opt.exe` and `package.txt`. Package format 2 records seven component
SHA-256 values and the required PE SDK ABI. The hashes cover the application,
model, translator, catalog and the three tool executables. Zig support files are
copied with the distribution and remain outside those seven hashes.

The broker checks component identities before launch, selects the package
translator and model, and uses
`%LOCALAPPDATA%\WANI\translation-v1\MODEL_HASH` as the default code cache.
`--translation-cache` overrides that directory. Explicit translator and model
options are rejected for a package. The translator selects tools beside its
executable. The package requires a matching installed WANI runtime.

Transport version 17 supplies the package SDK ABI to the worker. The
`wani_v6.sdk_abi(result_pointer) -> i32` service writes that 64-bit value.
Zero denotes a loose module with no package ABI requirement. A package requires
a nonzero value. The application compares it with its compiled catalog before
guest initialization and checks the linked SDK separately. Native engine
configuration identity is `wani-native64-4`. The standard wasm32 configuration
identity is `wani-standard32-3`. Both configurations enable epoch checks for
process exit. Cached artifacts use these execution settings; the guest import
ABI remains `wani_v6`.

## Registration ABI

The application exports `memory`, `__indirect_function_table`, `__stack_pointer`,
`w32w_current_pc(context)`, `w32w_application_abi()` and
`w32w_reserve(bytes, alignment)`. Its allocator returns zeroed storage which
remains live for the session. The indirect table must be growable.

Each guest Store registers its own translated modules. Console control threads
have independent x86 machine state, TEB, TLS, native stack and LastError storage.
Instruction specializations retain dynamic FS/GS bases. New TEB addresses reuse
the same code while guards retain the other decode-state values. A control
thread can request missing instructions through the same host service. The
compiler cache retains the guarded variants. Cold compilation adds event latency.

Binary compiler errors use a length with the high bit set and at most 32768
UTF-8 bytes. The broker reports those errors and captures compiler startup
stderr and exit codes. Closing the session terminates the compiler job before
joining its diagnostic reader.

A code module uses the Wasm `dylink.0` allocation header. It imports application
memory from `wani_v6.memory`, the shared table and stack pointer from `env`,
and immutable `env.__memory_base` and `env.__table_base` globals. Base globals
use the corresponding memory/table index width. The loader reserves data and
table storage, instantiates, compares `w32w_code_abi()` with the application,
applies data relocations and runs constructors.
Code modules can also import normal `wani_v6` services such as `vm_query`.
The worker uses the application service binder for those imports, then binds
the shared memory, table and globals.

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

## Registered entry probe

New applications can call `wani_v6.try_registered(context, pc: i64) -> i32`
before taking a snapshot. The context uses the application's address width.
The worker publishes fuel and checks candidates in this Store only. Each
module validates its assumptions. Zero means that execution has completed,
one means all candidates declined without effects, and higher status codes
propagate the accepted entry's failure. Only one permits a translation request.
The original translate import remains available to older applications.
