param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
foreach ($case in @(@('cookie_valid.exe', 0), @('cookie_invalid.exe', -1073740791))) {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $BuildDirectory $case[0]))
    $start.UseShellExecute = $false
    $process = [Diagnostics.Process]::Start($start)
    try {
        if (!$process.WaitForExit(10000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "Cookie check timed out: $($case[0])"
        }
        if ($process.ExitCode -ne $case[1]) { throw "Incorrect cookie-check exit: $($process.ExitCode)" }
    } finally { $process.Dispose() }
}
'Stack cookie checks passed'
