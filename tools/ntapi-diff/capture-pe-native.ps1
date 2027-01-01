# SPDX-License-Identifier: Apache-2.0
# Non-invasive two-pass Windows DTrace runner for unmodified x64 PE workloads (Option 3A + 3-II).
param([Parameter(Mandatory)][string]$RequestPath)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$request = Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json -AsHashtable
$dtrace = (Get-Command dtrace.exe -CommandType Application | Select-Object -First 1).Source
Add-Type -Path (Join-Path $PSScriptRoot '..\..\scripts\ntapi-process.cs')

$directory = Split-Path -Parent $RequestPath
$scriptPath = [string]$request.dtrace_script
$tracePath = [string]$request.trace_path
$logPath = [string]$request.dtrace_log
$timeout = [int]$request.timeout
$bufferMiB = if ($request.Contains('buffer_mib')) { [int]$request.buffer_mib } else { 16 }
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
        $target = [Wani.SuspendedProcess]::Start(
            [string]$request.executable,
            [string[]]$request.arguments,
            [string]$request.working_directory,
            [string]$request.stdin,
            [string]$request.stdout_path,
            [string]$request.stderr_path
        )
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
    foreach ($argument in @(
        '-q', '-b', "${bufferMiB}m", '-x', 'switchrate=10hz',
        '-s', $scriptPath, '-o', $tracePath,
        '--', [string]$target.Id, [string]$PID, [string]$handle
    )) {
        $info.ArgumentList.Add($argument)
    }
    if (Test-Path -LiteralPath $tracePath) { Remove-Item -LiteralPath $tracePath }
    $trace = [Diagnostics.Process]::Start($info)
    $diagnostics = $trace.StandardError.ReadToEndAsync()

    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $tracePath) -or (Get-Item -LiteralPath $tracePath).Length -eq 0) {
        if ($trace.HasExited) { throw "DTrace failed to start. $($diagnostics.Result)" }
        if ($clock.Elapsed.TotalSeconds -ge 20) { throw 'DTrace did not become ready in 20 seconds.' }
        Start-Sleep -Milliseconds 25
    }

    $target.Resume()
    $finished = $target.Wait($timeout * 1000)
    $exitCode = if ($finished) { $target.ExitCode } else { $null }
    $standardHandles = $target.StandardHandles
    $target.Dispose()
    $target = $null

    if (!$completion.Set()) { throw 'Could not signal DTrace to stop.' }
    if (!$trace.WaitForExit(30000)) { throw 'DTrace did not flush and exit in 30 seconds.' }
    $streamNames = @('stdin', 'stdout', 'stderr')
    for ($index = 0; $index -lt $streamNames.Count; ++$index) {
        ('STD_HANDLE {0} {1:x}' -f $streamNames[$index], $standardHandles[$index]) |
            Add-Content -LiteralPath $tracePath
    }
    $diagText = $diagnostics.Result
    $diagText | Set-Content -NoNewline -LiteralPath $logPath

    @{
        exit_code = $exitCode
        timed_out = !$finished
        dtrace_exit_code = $trace.ExitCode
        buffer_mib = $bufferMiB
    } | ConvertTo-Json | Set-Content -LiteralPath ([string]$request.result_path)
}
finally {
    if ($target) { $target.Dispose() }
    if ($trace) {
        if (!$trace.HasExited) { $trace.Kill() }
        $trace.Dispose()
    }
    $completion.Dispose()
}
