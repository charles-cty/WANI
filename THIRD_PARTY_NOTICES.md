# Third-party notices

WANI's original source is licensed under Apache-2.0. See `LICENSE`.

The worker embeds wasm3, revision `28ecb9af6d2040e474a70f7cb7f43666740141fb`, under the MIT license. Copyright (c) 2019 Steven Massey, Volodymyr Shymanskyy. The full license is in the selected wasm3 checkout (`_deps/wasm3/LICENSE` by default).

The AOT compiler and runtime embed the Wasmtime and Cranelift fork under the
Apache-2.0 license with LLVM exception. See `third_party/wasmtime/LICENSE` and
the pinned Cargo lockfiles under `engine` for its Rust dependencies.

The Win32 guest library and Win32 example contain WINE code from revision `7384c8babcaa411a0014bf223068a633d7bfa899`, under LGPL-2.1-or-later. The complete `dlls/kernelbase/file.c` translation unit is compiled, with unreachable functions removed by the linker. Its copyright holders include John Burton, Alexandre Julliard, and Jeff Zaroyko. WINE headers and generated IDL headers retain their individual copyright and license notices. The license is at `third_party/wine/COPYING.LIB`.

The guest library also compiles the complete `dlls/bcryptprimitives/main.c` translation unit. Copyright 2023 Christopher S. Denton.

The checkout includes original WINE sources and headers under `third_party/wine`, the header patch under `patches/wine`, adapters under `guest`, and build scripts under `scripts`. `build/win32/sdk/lib/wani-win32.a` can be replaced or rebuilt. The example application source is included, and `scripts/compile-win32.ps1` relinks it with the library. See `docs/win32-sdk.md` for rebuilding and relinking. WANI places no additional restriction on modifying the WINE portion or reverse engineering a combined application to debug such modifications. Applications distributed by other parties must supply their own applicable relinking material.

`patches/wine/0002-wasm-directory-search.patch` modifies search cleanup for the
WASM execution model and checks critical-section initialization failure. It is
applied to the build-tree copy of the complete WINE source file.

WASI SDK provides the guest compiler and linker. The freestanding example does not link WASI libc. LLVM and SDK component licenses apply to the build tools, which are separate build dependencies.
