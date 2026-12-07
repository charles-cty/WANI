# C runtime port validation

The Windows Release build passed all 23 CTest suites in 75.10 seconds. This
includes the new `c_runtime` and `text_service` suites, both SDK suites, Win32
and NT comparisons, memory, sandbox, worker dependency, process lifetime,
command-line, stream, cache and performance checks. The native-address worker
continues to pass the NTDLL-only dependency check.

The CRT test compares MSVC, wasm32 and wasm64 builds of one C source. It checks
constructor ordering, allocation, failed realloc preservation, aligned storage,
strings, formatting and scanning, long-double argument layout, math, binary
and CRLF files, EOF, seek, pushback, per-thread errno, locale changes, character
conversion and normal, explicit and immediate exit. Output bytes and exit codes
have independent expectations. The text-service test checks Windows NLS results
and rejects malformed request records.

An expanded CRT test then passed separately on all three targets. It also checks
`_beginthread` automatic handle closure and the `German_Germany.1252` locale name.
The final CRT and text-service checks passed again after fixing truncated ANSI
image-name output; the short buffer now contains the available prefix and NUL.
Both Windows SDK suites passed again with Zig 0.16.0 as the application compiler.

Both SDK widths were rebuilt and installed at the default WSL locations. The
current CRT fixture compiled with WSL Zig 0.17.0-dev, linked with the single
installed `wani-win32.a`, passed `wasm-tools validate`, and executed successfully
on Windows at both widths. The installed SDKs include the Wine, musl and Zig
license notices. Wine's source submodule remains unchanged.

The Windows validation directory is `C:\My\Temp\wani-mounts`. Retained logs and
CTest XML are under `out/ucrt` in the WSL checkout.

## Resolved integration issues

- Wine's C runtime needs its own headers before compiler resource headers.
  The previous wasm32 WASI headers and temporary wide-character declarations
  caused type and `swprintf` conflicts. Both widths now use Wine headers, and
  Wine supplies the previous memory and wide-string helpers.
- Wine's native DLL entry and exception machinery assume CPU register contexts,
  loader notifications and GUI error dialogs. The port connects C runtime
  initialization and thread cleanup to the SDK, uses the guest trap path for
  fatal runtime errors, and reports assertion dialogs through stderr. Native
  C++ unwinding and setjmp implementations remain architecture-specific.
- The first CRT link exposed missing NLS, bitmap, formatting aliases, image-name
  and compiler support dependencies. These now use the broker NLS service,
  Wine bitmap implementation, C entry adapters and Zig compiler-rt. Compiler-rt
  archive members are merged into `wani-win32.a` to retain a single-library link.
- The first broker NLS response lacked a matching worker response-validation
  branch. The worker left response bytes pending and reported completion status
  10 instead of the expected 12. Adding the response contract fixed the channel.
  Completion diagnostics now include both status values.
- CRT read-only opens pass valid file attributes for an existing file. The SDK
  previously rejected these before the open. It now accepts the supported bits;
  mount access policy and host open checks still apply.
- Clang 23 and Zig's Clang frontend use different main symbols for freestanding
  targets. Applications now use a WASI compile target with Wine headers and a
  direct WANI-only final link. Both standard main forms pass with both compilers.
- Constructors must run after CRT initialization. The link exports
  `__wasm_call_ctors`, and SDK startup invokes it after publishing initialized
  state. The fixture checks one execution and safe repeated SDK initialization.
- Wasm long double has a different argument layout from Windows double. The
  formatting and scanning adapters consume and store the compiler's actual
  representation while retaining Wine's conversion precision.
- A 64-detached-thread test exhausted the existing engine fuel budget. Each
  child receives reserved fuel, and detached children do not perform a parent
  join that refunds it. The integration test uses four detached threads to
  verify the CRT handshake and cleanup within the default resource contract.

## Tool and instruction issues

The following failed probes were corrected without installing dependencies:

```sh
sed -n '1,110p' patches/wine/0001-wasm-platform.patch
ls -la /mnt/c/Users /mnt/c/Temp /mnt/c/work /mnt/e/Temp
ls /mnt/c/My/Temp/wani-nt-coverage-3CJ9J7/wasi-sdk-34.0-x86_64-windows/lib/clang/21/lib/wasi
rg -n '__multi3' /home/ubuntu/.local/share/zig/lib/compiler_rt* /home/ubuntu/.local/lib/zig*/lib/compiler_rt* --glob '*.zig'
rg -n 'Copyright|LLVM|Apache' /home/ubuntu/zig/lib/compiler_rt/{mulXi3.zig,float_from_int.zig,common.zig}
clang --target=wasm64-pc-windows-msvc -dM -E -x c /dev/null
zig cc -target wasm64-freestanding -mlong-double-64 -c out/ucrt/hello.c -nostdlibinc -D_WIN32 -D_WIN64 -I out/ucrt/sdk64/include/msvcrt -I out/ucrt/sdk64/include -o out/ucrt/long-double.o
```

The patch is named `0001-wasm-architecture.patch`. The Windows work directory
was found in the prior validation document. WASI SDK 34 contains Clang 23, and
`zig env` identified the installed Zig paths. The guessed Zig `common.zig`
file does not exist. The Windows Wasm target triple and long-double compiler
option are unsupported. Source-side argument adaptation handles the latter.
Some early reads also looked for `atexit.c` and `printf.c` under `dlls/msvcrt`;
these overrides are under `dlls/ucrtbase`.

The first native C++ checks exposed a string passed to a `const char*` diagnostic
helper and a narrowing list initialization in the new text test. The code now
throws the constructed diagnostic directly and converts the test selector
explicitly. Several patch applications had stale context; exact edits followed
fresh reads of the target lines. `git diff --check` passes.

The initial mount probe used a nested mount without a parent:

```powershell
& .\build\wani.exe run .\crt64.wasm --cache off --memory-mib 64 --mount "C:\output" "$PWD\ucrt-output" --cwd "C:\output" --timeout-ms 20000
```

It was replaced with one mounted test root containing its output directory.

The Windows sparse Wine checkout has no working-tree `COPYING.LIB`. This command
failed until the license was included in the pinned Git archive export:

```powershell
Copy-Item -LiteralPath "$WineDirectory\COPYING.LIB" -Destination "$sdk\licenses\Wine-LGPL-2.1.txt" -Force
```

This PowerShell expression returned both Zig installations and formed an invalid
combined license path:

```powershell
$zigRoot = Split-Path (Get-Command $ZigExecutable -CommandType Application -ErrorAction Stop).Source -Parent
```

Tool resolution now selects the first application and uses that same executable
for the build and license path. Both Clang and Zig application builds pass.

MSVC toolchain initialization and CMake/Ninja-generated build commands internally
invoke `cmd.exe`. Their calls appear in build output. Agent-issued Windows
commands used `pwsh.exe`, Windows-local paths and working directories, with UNC
paths used only for boundary copies. The blanket instruction to never use CMD
conflicts with these prescribed tools' internal implementation; the native
Windows build procedure was retained. Existing Rust linker-output warnings
about import-library creation did not affect the build or checks.
