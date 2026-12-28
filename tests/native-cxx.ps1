param([Parameter(Mandatory)][string]$BuildDirectory, [Parameter(Mandatory)][string]$Image)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$base = @('run-pe', $Image, '--mount-ro', 'C:\', $build, '--memory-mib', '64')
foreach ($mode in @('', 'u', 'n')) {
    $arguments = $base
    if ($mode) { $arguments += @('--', $mode) }
    $result = Invoke-TestProcess "$build\wani.exe" $arguments $build
    $expected = if ($mode -eq 'u') { 1 } elseif ($mode -eq 'n') { 73 } else { 0 }
    if ($mode -eq 'u') {
        if ($result.ExitCode -ne 1 -or $result.Stderr -notmatch 'exit 3765269347') {
            throw "Uncaught C++ exception did not fail the worker: $($result.ExitCode). $($result.Stderr)"
        }
    } elseif ($result.ExitCode -ne $expected -or $result.Stderr) {
        throw "C++ mode '$mode' failed: expected $expected, got $($result.ExitCode). $($result.Stderr)"
    }
}
