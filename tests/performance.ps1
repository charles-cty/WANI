param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$output = Join-Path ([IO.Path]::GetTempPath()) ('wani-performance-test-' + [guid]::NewGuid().ToString('N'))
try {
    & "$PSScriptRoot\..\scripts\benchmark.ps1" -BuildDirectory $BuildDirectory -OutputDirectory $output -Samples 3 -Cycles 2
    $metadata = Get-Content -LiteralPath "$output\metadata.json" -Raw | ConvertFrom-Json
    if (!$metadata.CompletedUtc) { throw 'Missing completion record' }
    $cycles = @(Import-Csv -LiteralPath "$output\cycles.csv")
    $summary = @(Import-Csv -LiteralPath "$output\summary.csv")
    $expected = (24 * 3 - 1)
    if ($cycles.Count -ne $expected * 3 * 2 -or $summary.Count -ne $expected) { throw 'Missing performance cases' }
    $sessions = @(Import-Csv -LiteralPath "$output\sessions.csv")
    foreach ($row in $sessions) {
        if ($row.Runtime -ne 'native' -and $row.Kind -eq 'run' -and
            ($row.cache -ne 'hit' -or [double]$row.compile_ms -ne 0)) { throw 'Runtime measurement compiled a module' }
    }
    'Performance contract passed'
} finally { if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force } }
