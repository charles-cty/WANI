param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-messages-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    & "$build\pipe-messages-native.exe"
    foreach ($width in @(32,64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\pipe-messages.c" -OutputFile "$root\messages$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
        & "$build\wani.exe" run "$root\messages$width.wasm" --memory-mib 64 --timeout-ms 30000
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
