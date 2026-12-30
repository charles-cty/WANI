param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$source = Split-Path $PSScriptRoot -Parent
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-registry-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    foreach ($width in 32, 64) {
        $compile = @{
            SourceFiles = "$PSScriptRoot\registry.c"
            OutputFile = "$root\registry$width.wasm"
            AddressBits = $width
            WasiSdkDirectory = $WasiSdkDirectory
            SdkDirectory = "$build\win$width\sdk"
        }
        & "$source\scripts\compile-win32.ps1" @compile
    }
    foreach ($width in 32, 64) {
        $other = 96 - $width
        $common = @('run', "$root\registry$width.wasm", '--mount-ro', 'C:\', $root, '--handles', '128', '--memory-mib', '128')
        $hive = "$root\registry$width.hiv"
        & "$build\wani.exe" @common --registry-hive $hive -- parent "C:\registry$other.wasm"
        & "$build\wani.exe" @common --registry-hive $hive -- read
        & "$build\wani.exe" @common -- isolated
        & "$build\wani.exe" @common -- pe
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
