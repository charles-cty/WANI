# SPDX-License-Identifier: Apache-2.0
param([Parameter(Mandatory)][string]$RequestPath)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$request = Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json -AsHashtable
$dtrace = (Get-Command dtrace.exe -CommandType Application | Select-Object -First 1).Source
Add-Type -Path (Join-Path $PSScriptRoot '..\..\scripts\ntapi-process.cs')
$directory = Split-Path -Parent $RequestPath
$tracePath = Join-Path $directory 'trace.txt'
$script = Join-Path $PSScriptRoot 'native.d'
$timeout = [int]$request.timeout
$overrides = @{}

$target = $null
$trace = $null
$completion = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset)
try {
    try {
        foreach ($entry in $request.environment.GetEnumerator()) {
            $overrides[$entry.Key] = [Environment]::GetEnvironmentVariable($entry.Key)
            [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value)
        }
        $target = [Wani.SuspendedProcess]::Start($request.executable, [string[]]$request.arguments,
            $directory, $request.stdin, (Join-Path $directory 'stdout.bin'), (Join-Path $directory 'stderr.bin'))
    }
    finally {
        foreach ($entry in $overrides.GetEnumerator()) {
            [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value)
        }
    }
    $handle = $completion.SafeWaitHandle.DangerousGetHandle().ToInt64()
    $info = [Diagnostics.ProcessStartInfo]::new($dtrace)
    $info.WorkingDirectory = $directory
    $info.UseShellExecute = $false
    $info.RedirectStandardError = $true
    foreach ($argument in @('-q', '-b', '8m', '-x', 'switchrate=10hz', '-s', $script, '-o', $tracePath,
            '--', [string]$target.Id, [string]$PID, [string]$handle)) {
        $info.ArgumentList.Add($argument)
    }
    $trace = [Diagnostics.Process]::Start($info)
    $diagnostics = $trace.StandardError.ReadToEndAsync()

    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $tracePath) -or (Get-Item -LiteralPath $tracePath).Length -eq 0) {
        if ($trace.HasExited) { throw "DTrace failed to start. $($diagnostics.Result)" }
        if ($clock.Elapsed.TotalSeconds -ge 15) { throw 'DTrace did not become ready in 15 seconds.' }
        Start-Sleep -Milliseconds 25
    }
    $target.Resume()
    $finished = $target.Wait($timeout * 1000)
    $exitCode = if ($finished) { $target.ExitCode } else { $null }
    $target.Dispose()
    $target = $null
    if (!$completion.Set()) { throw 'Could not signal DTrace to stop.' }
    if (!$trace.WaitForExit(20000)) { throw 'DTrace did not flush and exit in 20 seconds.' }
    $diagnostics.Result | Set-Content -NoNewline -LiteralPath (Join-Path $directory 'dtrace.log')
    if ($trace.ExitCode -ne 0 -or $diagnostics.Result.Trim()) { throw "DTrace reported an error. $($diagnostics.Result)" }

    @{ exit_code = $exitCode; timed_out = !$finished } | ConvertTo-Json |
        Set-Content -LiteralPath (Join-Path $directory 'process.json')
}
finally {
    if ($target) { $target.Dispose() }
    if ($trace) {
        if (!$trace.HasExited) { $trace.Kill() }
        $trace.Dispose()
    }
    $completion.Dispose()
}
