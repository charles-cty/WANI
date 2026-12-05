# Third-party notices

WANI's original source is licensed under Apache-2.0. See `LICENSE`.

The wasm32 compiler and runtime embed upstream Wasmtime and Cranelift. The
wasm64 path embeds the WANI fork. Both use the Apache-2.0 license with LLVM
exception. See `third_party/wasmtime/LICENSE` and the pinned Cargo lockfiles
under `engine` for versions, sources and Rust dependencies.

The optional `wani-worker32-st-wasm3` worker embeds [wasm3](https://github.com/wasm3/wasm3)
under the MIT license. The prebuilt package includes its license.

The Win32 guest library and Win32 example contain WINE code from revision `7384c8babcaa411a0014bf223068a633d7bfa899`, under LGPL-2.1-or-later. The complete `dlls/kernelbase/file.c` translation unit is compiled, with unreachable functions removed by the linker. Its copyright holders include John Burton, Alexandre Julliard, and Jeff Zaroyko. WINE headers and generated IDL headers retain their individual copyright and license notices. The license is at `third_party/wine/COPYING.LIB`.

The guest library also compiles the complete `dlls/bcryptprimitives/main.c` translation unit. Copyright 2023 Christopher S. Denton.

`guest/file-policy.c` adapts Wine's file copy and temporary file operations.
It uses the same LGPL-2.1-or-later license as the source file.

The checkout includes original WINE sources and headers under `third_party/wine`, patches under `patches/wine`, adapters under `guest`, and build scripts under `scripts`. `build/win32/sdk/lib/wani-win32.a` can be replaced or rebuilt. The example application source is included, and `scripts/compile-win32.ps1` relinks it with the library. See `docs/win32-sdk.md` for rebuilding and relinking. WANI places no additional restriction on modifying the WINE portion or reverse engineering a combined application to debug such modifications. Applications distributed by other parties must supply their own applicable relinking material.

The build applies the patches to the build-tree copies of the complete Wine
sources and headers. The file semantics patch modifies search cleanup for
Wasm and checks critical-section initialization failure.

WASI SDK provides the guest compiler and linker. The freestanding example does not link WASI libc. LLVM and SDK component licenses apply to the build tools, which are separate build dependencies.
