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
        @{ Target = 'wasm64'; Define = ''; Outcome = 'access-violation' },
        @{ Target = 'wasm32'; Define = ''; Outcome = 'guard-page' },
        @{ Target = 'wasm32'; Define = ''; Outcome = 'wrong-width' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_FUEL'; Outcome = 'out-of-fuel' },
        @{ Target = 'wasm32'; Define = ''; Outcome = 'wasm32-unwrapped-offset' },
        @{ Target = 'wasm64'; Define = ''; Outcome = 'wasm64-offset-overflow' },
        @{ Target = 'wasm32'; Define = 'WANI_TEST_AOT_LINEAR'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_LINEAR'; Outcome = '37' },
        @{ Target = 'wasm64'; Define = 'WANI_TEST_AOT_BULK_FAULT'; Outcome = 'bulk-fault' }
    )) {
        $module = Join-Path $root 'guest.wasm'
        $source = if ($case.Outcome -like '*offset*') { 'aot-offset.S' } else { 'aot-guest.c' }
        $clangArgs = @("--target=$($case.Target)", '-O2', '-ffreestanding', '-nostdlib', '-mbulk-memory',
            '-Wl,--no-entry', '-Wl,--export-memory', '-Wl,--global-base=65536', '-Wl,--no-stack-first',
            '-Wl,--export=wani_main', '-o', $module, (Join-Path $PSScriptRoot $source))
        if ($case.Define) { $clangArgs += "-D$($case.Define)" }
        & "$WasiSdkDirectory\bin\clang.exe" @clangArgs
        $width = if ($case.Outcome -eq 'wrong-width') { 'wasm64' } else { $case.Target }
        & "$BuildDirectory\aot-worker\wani_aot_tests.exe" $module $case.Outcome $width
    }
    [IO.File]::WriteAllBytes($module, [byte[]](0,97,115,109,1,0,0))
    & "$BuildDirectory\aot-worker\wani_aot_tests.exe" $module invalid-module wasm32
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
