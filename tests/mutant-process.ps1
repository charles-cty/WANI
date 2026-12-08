param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-mutants-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root, "$root\output" | Out-Null
try {
    foreach ($width in @(32,64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\mutant-process.c" -OutputFile "$root\mutant$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
    }
    foreach ($parent in @(32,64)) {
        foreach ($child in @(32,64)) {
            "MUTANT`t$parent`t$child"
            & "$build\wani.exe" run "$root\mutant$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 64 --gas 50000000000 --timeout-ms 30000 -- "C:\mutant$child.wasm"
        }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
