param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-aot-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    foreach ($case in @(
        @{ Target = 'wasm32'; Define = ''; Outcome = '37' },
        @{ Target = 'wasm64'; Define = ''; Outcome = '37' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_SECTION'; Outcome = 'section-alias' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_SECTION'; Outcome = 'section-alias' },
        @{ Target = 'wasm64'; Define = ''; Outcome = 'access-violation' },
        @{ Target = 'wasm32'; Define = ''; Outcome = 'guard-page' },
        @{ Target = 'wasm32'; Define = ''; Outcome = 'wrong-width' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_FUEL'; Outcome = 'out-of-fuel' },
        @{ Target = 'wasm32'; Define = ''; Outcome = 'wasm32-unwrapped-offset' },
        @{ Target = 'wasm64'; Define = ''; Outcome = 'wasm64-offset-overflow' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_LINEAR'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_LINEAR'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_BULK_FAULT'; Outcome = 'bulk-fault' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_ATOMICS'; Outcome = '37' },
        @{ Target = 'wasm32'; Define = ''; Threads = $true; Shared = $true; MemoryImport = 'wani_v3,memory'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = ''; Threads = $true; Shared = $true; MemoryImport = 'wani_v3,memory'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_ATOMICS'; Outcome = '37' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_ATOMIC_WAKE'; Outcome = 'atomic-wake' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_ATOMIC_WAKE'; Outcome = 'atomic-wake' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_LINEAR'; Shared = $true; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_LINEAR'; Shared = $true; Outcome = '37' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_LINEAR'; Shared = $true; MemoryImport = 'wani_v3,memory'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_LINEAR'; Shared = $true; MemoryImport = 'wani_v3,memory'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_LINEAR'; Shared = $true; MemoryImport = 'env,memory'; Outcome = 'invalid-module' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_LINEAR'; MemoryImport = 'wani_v3,memory'; Outcome = 'invalid-module' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_ATOMIC_OVERFLOW'; Outcome = 'atomic-bounds' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_ATOMIC_OVERFLOW'; Outcome = 'atomic-bounds' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_ATOMIC_MISALIGNED'; Outcome = 'atomic-misaligned' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_ATOMIC_WAIT_UNSHARED'; Outcome = 'atomic-unshared' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_ATOMIC_NOTIFY_UNSHARED'; Outcome = '37' }
    )) {
        $module = Join-Path $root 'guest.wasm'
        $atomics = $case.Define -like 'WANI_TEST_ATOMIC*'
        $source = if ($case.ContainsKey('Threads')) { 'aot-thread.c' } elseif ($atomics) { 'aot-atomic.S' } elseif ($case.Outcome -like '*offset*') { 'aot-offset.S' } else { 'aot-guest.c' }
        $clangArgs = @("--target=$($case.Target)", '-O2', '-ffreestanding', '-nostdlib', '-mbulk-memory',
            '-Wl,--no-entry', '-Wl,--export-memory', '-Wl,--global-base=65536', '-Wl,--no-stack-first',
            '-Wl,--export=wani_main', '-o', $module, (Join-Path $PSScriptRoot $source))
        if ($case.Define) { $clangArgs += "-D$($case.Define)" }
        if ($case.ContainsKey('Threads')) {
            $clangArgs += "-I$PSScriptRoot/../src", '-Wl,--export=__stack_pointer', '-Wl,--export=wani_thread_start',
                '-Wl,--export=__wasm_init_tls', '-Wl,--export=__tls_size', '-Wl,--export=__tls_align'
        }
        $shared = $case.ContainsKey('Shared') -or ($atomics -and $case.Define -notlike '*_UNSHARED')
        if ($atomics -or $shared) { $clangArgs += '-matomics' }
        if ($shared) {
            $clangArgs += '-Xlinker', '--extra-features=atomics,bulk-memory', '-Wl,--shared-memory',
                '-Wl,--max-memory=4259840'
        }
        if ($case.ContainsKey('MemoryImport')) {
            $clangArgs += '-Xlinker', "--import-memory=$($case.MemoryImport)"
        }
        & "$WasiSdkDirectory\bin\clang.exe" @clangArgs
        $width = if ($case.Outcome -eq 'wrong-width') { 'wasm64' } else { $case.Target }
        & "$BuildDirectory\aot-worker\wani_aot_tests.exe" $module $case.Outcome $width
    }
    [IO.File]::WriteAllBytes($module, [byte[]](0,97,115,109,1,0,0))
    & "$BuildDirectory\aot-worker\wani_aot_tests.exe" $module invalid-module wasm32
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
