param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-large-modules-' + [guid]::NewGuid().ToString('N'))
function Write-Unsigned([IO.Stream]$Stream, [uint32]$Value) {
    while ($Value -ge 128) {
        $Stream.WriteByte([byte](($Value -band 127) -bor 128))
        $Value = $Value -shr 7
    }
    $Stream.WriteByte([byte]$Value)
}
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    foreach ($width in @(32, 64)) {
        $fixture = if ($width -eq 32) { 'standard_zero.wasm' } else { 'abi_tests64.wasm' }
        $module = Join-Path $root "large$width.wasm"
        Copy-Item -LiteralPath (Join-Path $build $fixture) -Destination $module
        $stream = [IO.File]::Open($module, [IO.FileMode]::Append, [IO.FileAccess]::Write)
        try {
            $name = [Text.Encoding]::UTF8.GetBytes('wani.debug')
            $payload = 24 * 1024 * 1024
            $stream.WriteByte(0)
            Write-Unsigned $stream $payload
            Write-Unsigned $stream $name.Length
            $stream.Write($name)
            $remaining = $payload - 1 - $name.Length
            $zeros = [byte[]]::new(65536)
            while ($remaining -gt 0) {
                $count = [Math]::Min($remaining, $zeros.Length)
                $stream.Write($zeros, 0, $count)
                $remaining -= $count
            }
        } finally { $stream.Dispose() }
        & (Join-Path $build 'wani.exe') compile $module --cache off --metrics (Join-Path $root 'metrics.json')
        $result = Get-Content -LiteralPath (Join-Path $root 'metrics.json') -Raw | ConvertFrom-Json
        if ($result.address_bits -ne $width -or $result.artifact_bytes -le 0) {
            throw "Large module compilation failed for $width bits."
        }
    }
    'Large module compilation passed for wasm32 and native wasm64.'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
