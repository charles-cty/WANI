param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-context-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    Copy-Item -LiteralPath "$source\tests\fixtures\activation.manifest" -Destination "$root\activation.manifest"
    & "$build\activation-context-native.exe" "$root\activation.manifest"
    foreach ($width in @(32, 64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\activation-context.c" -OutputFile "$root\context$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
        & "$build\wani.exe" run "$root\context$width.wasm" --mount-ro 'C:\' $root --cwd 'C:\' -- 'C:\activation.manifest'
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
