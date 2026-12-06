# Host-translation validation, 2026-12-06

The broker and both worker variants build on Windows with MSVC and Rust.
The standard worker also passes a WSL Cargo check. Stack-cookie and native
worker-dependency CTest cases pass.

Win32Wasmify's `tools/test-host-wani.ps1` builds a wasm64 application with no AOT
instruction entries. Two Windows runs return 13. Every first entry requires the
native translator, Zig, Wasm LLD, broker AOT compiler and code-module loader.
The fixture checks dynamic integer inputs, changed instruction bytes, overlapping
32-bit and 64-bit streams, cache reuse and fault metadata. Guest code is mapped
outside the linear window. Application and compiler use global Windows Zig
0.16.0 and Wasm LLD 21.1.8.

The final PE32 and PE32+ image applications each run twice on native64 and
return 13. They are 353338 and 345649 bytes. These checks establish
the supported fixture behavior, not arbitrary x86 or Windows API coverage.

The broker now retains one framed binary compiler process for the session.
It loads the model once and processes repeated bounded requests. A code module
can list up to 16 guarded entry addresses; the worker registers every listed
address after relocation and initialization. The four-instruction ADD/ADD/SUB/ADD
fixture uses one module. A trailing incomplete instruction does not fault
discovery. Changed bytes, overlapping instruction starts and decode-context
changes still require matching guards. The Windows no-AOT fixture passes twice
with these changes: cold worker time is about 26 seconds and cached time about
1.2 seconds. Both worker variants and the broker rebuild. The standard worker
passes its WSL Cargo check. `stack_cookie` and `worker_dependencies` pass again.

Resolved integration issues:

- The native worker requires the existing `calloc`/`free` allocation interface;
  its minimal CRT does not export `malloc`.
- The host translator needs child compiler processes. Its job now permits
  16 processes while retaining an aggregate memory limit and timeout.
- Native translation request reads must use `WaniAddressSpace::read`.
  Wasmtime's shared-memory slice API panics for native address windows.
- The code-module allocator must zero its data region before instantiation.
  Reused initialization flags otherwise skip shared-data setup.
- The first fixture exceeded the default 16 MiB linear budget. Its test uses
  the intended 256 MiB budget.
- Old Windows LLD 18 generated an invalid wasm64 element offset. LLD 21.1.8
  emits the correct offset. Tool paths are selected after Visual Studio shell
  initialization, which can replace PATH.
- Visual Studio initialization initially printed a stale UNC working-directory
  warning. Both PowerShell location and .NET current directory now point to a
  Windows-local directory. Builds use copied Windows-local sources.

Compiler-specific issues and exact failed command probes are recorded in
Win32Wasmify's `docs/validation.md`. The transport and module contract are in
[host-translation.md](host-translation.md).
