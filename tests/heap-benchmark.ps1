param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [ValidateRange(1, 100)][int]$Samples = 5
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-heap-benchmark-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
    $compileOptions = @{
        SourceFiles = "$PSScriptRoot\sdk-heap.c"
        OutputFile = "$root\heap.wasm"
        WasiSdkDirectory = $WasiSdkDirectory
        SdkDirectory = "$build\win64\sdk"
        AddressBits = 64
    }
    & "$source\scripts\compile-win32.ps1" @compileOptions
    'sample,initial_commit,burst_commit,shrunk_commit,released_commit,burst_ms,small_ms'
    for ($sample = 0; $sample -lt $Samples; ++$sample) {
        & "$build\wani.exe" run "$root\heap.wasm" "$root\input" "$root\output" --memory-mib 64 --gas 10000000000 --timeout-ms 60000 -- bench
        $bytes = [IO.File]::ReadAllBytes("$root\output\heap-metrics.bin")
        if ($bytes.Length -ne 56) { throw 'Invalid heap benchmark record' }
        $values = @(for ($index = 0; $index -lt 7; ++$index) { [BitConverter]::ToUInt64($bytes, $index * 8) })
        $burst = (1000.0 * $values[5] / $values[0]).ToString('F3', [Globalization.CultureInfo]::InvariantCulture)
        $small = (1000.0 * $values[6] / $values[0]).ToString('F3', [Globalization.CultureInfo]::InvariantCulture)
        "$sample,$($values[1]),$($values[2]),$($values[3]),$($values[4]),$burst,$small"
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
