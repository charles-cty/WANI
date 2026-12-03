# SPDX-License-Identifier: Apache-2.0
param(
    [Parameter(Mandatory)][string]$Executable,
    [string[]]$Arguments = @(),
    [string]$WorkingDirectory = (Get-Location).Path,
    [string]$StandardInputPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$RulesPath,
    [scriptblock]$PrepareWorkload = {},
    [scriptblock]$TestWorkload,
    [ValidateRange(1, 100)][int]$Repetitions = 3,
    [ValidateRange(1, 3600)][int]$TimeoutSeconds = 30,
    [ValidateRange(1, 64)][int]$TraceBufferMiB = 8
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Run this script in x64 PowerShell on Windows.'
}
$dtrace = (Get-Command dtrace.exe -CommandType Application | Select-Object -First 1).Source
if ($null -eq ('Wani.SuspendedProcess' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'ntapi-process.cs')
}

$Executable = (Resolve-Path -LiteralPath $Executable).ProviderPath
$WorkingDirectory = (Resolve-Path -LiteralPath $WorkingDirectory).ProviderPath
$inputFile = if ($StandardInputPath) { (Resolve-Path -LiteralPath $StandardInputPath).ProviderPath } else { 'NUL' }
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
foreach ($path in @($Executable, $WorkingDirectory, $inputFile, $outputPath, $PSScriptRoot)) {
    if ($path.StartsWith('\\')) { throw 'Use Windows-local paths for the probe and workload.' }
}
$rules = @(Get-Content -LiteralPath $RulesPath -Raw | ConvertFrom-Json -AsHashtable)
if ($rules.Count -eq 0) { throw 'The rules file must contain at least one output substitution.' }
$ruleNames = @{}
foreach ($rule in $rules) {
    if ($rule['Name'] -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_-]*$' -or
        $rule['Api'] -cnotmatch '^Nt[A-Za-z0-9]+$' -or $ruleNames.ContainsKey($rule['Name'])) {
        throw 'Rules require a unique Name and an Nt syscall Api.'
    }
    $ruleNames[$rule['Name']] = $true
    if ($rule.Contains('MatchArgument') -ne $rule.Contains('MatchValue')) {
        throw "Rule '$($rule.Name)' requires both MatchArgument and MatchValue when filtering a call."
    }
    $numberKeys = @('BufferArgument', 'LengthArgument', 'Offset', 'Width', 'Value')
    if ($rule.Contains('MatchArgument')) { $numberKeys += 'MatchArgument', 'MatchValue' }
    foreach ($key in $numberKeys) {
        $number = [uint64]0
        if ([string]$rule[$key] -cnotmatch '^[0-9]+$' -or
            ![uint64]::TryParse([string]$rule[$key], [ref]$number)) {
            throw "Rule '$($rule.Name)' requires an unsigned integer for $key."
        }
        $rule[$key] = $number
    }
    if ($rule.BufferArgument -gt 10 -or $rule.LengthArgument -gt 10 -or
        $rule.BufferArgument -eq $rule.LengthArgument -or $rule.Offset -gt [uint32]::MaxValue -or
        $rule.Width -notin 1, 2, 4, 8 -or
        ($rule.Width -lt 8 -and $rule.Value -ge ([uint64]1 -shl (8 * $rule.Width)))) {
        throw "Invalid output layout in rule '$($rule.Name)'."
    }
    if ($rule.Contains('MatchArgument') -and $rule.MatchArgument -gt 10) {
        throw "Invalid argument selector in rule '$($rule.Name)'."
    }
}

function Start-SubstitutionTrace([string]$path, [string[]]$macros) {
    $info = [Diagnostics.ProcessStartInfo]::new($dtrace)
    $info.WorkingDirectory = $PSScriptRoot
    $info.UseShellExecute = $false
    $info.RedirectStandardError = $true
    $script = Join-Path $PSScriptRoot 'ntapi-substitute-output.d'
    $options = @('-w', '-q', '-b', "${TraceBufferMiB}m", '-x', 'switchrate=10hz', '-s', $script, '-o', $path)
    foreach ($argument in ($options + '--' + $macros)) {
        $info.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($info)
    return @{ Process = $process; Error = $process.StandardError.ReadToEndAsync(); Path = $path }
}

function Invoke-WorkloadRun([string]$name, [object[]]$selectedRules) {
    $runPath = (New-Item -ItemType Directory -Path (Join-Path $outputPath $name)).FullName
    $stdout = Join-Path $runPath 'stdout.bin'
    $stderr = Join-Path $runPath 'stderr.bin'
    & $PrepareWorkload $WorkingDirectory | Out-Null
    $traces = [ordered]@{}
    $completion = $null
    $target = $null
    try {
        $target = [Wani.SuspendedProcess]::Start($Executable, $Arguments, $WorkingDirectory, $inputFile, $stdout, $stderr)
        if ($selectedRules.Count) {
            $completion = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset)
            $prefix = @([string]$target.Id, [string]$PID, [string]$completion.SafeWaitHandle.DangerousGetHandle().ToInt64())
        }
        foreach ($rule in $selectedRules) {
            $selector = if ($rule.Contains('MatchArgument')) { @($rule.MatchArgument, "$($rule.MatchValue)ULL") }
            else { @(11, '0ULL') }
            $macros = $prefix + $rule.Api + $selector +
                @($rule.BufferArgument, $rule.LengthArgument, $rule.Offset, $rule.Width, "$($rule.Value)ULL")
            $tracePath = Join-Path $runPath "substitution-$($rule.Name).csv"
            $traces[$rule.Name] = Start-SubstitutionTrace $tracePath $macros
        }

        $clock = [Diagnostics.Stopwatch]::StartNew()
        foreach ($trace in $traces.Values) {
            while (!(Test-Path -LiteralPath $trace.Path) -or (Get-Item -LiteralPath $trace.Path).Length -eq 0) {
                if ($trace.Process.HasExited) { throw "DTrace failed to start. $($trace.Error.Result)" }
                if ($clock.Elapsed.TotalSeconds -ge 15) { throw 'DTrace did not become ready in 15 seconds.' }
                Start-Sleep -Milliseconds 25
            }
        }
        $target.Resume()
        $finished = $target.Wait($TimeoutSeconds * 1000)
        $exitCode = if ($finished) { $target.ExitCode } else { $null }
        $target.Dispose()
        $target = $null
        if ($completion -and !$completion.Set()) { throw 'Could not stop the DTrace sessions.' }

        $changes = @{}
        $drain = [Diagnostics.Stopwatch]::StartNew()
        foreach ($entry in $traces.GetEnumerator()) {
            $trace = $entry.Value
            $remaining = [Math]::Max(0, 30000 - $drain.ElapsedMilliseconds)
            if (!$trace.Process.WaitForExit($remaining)) { throw 'DTrace did not flush and exit in 30 seconds.' }
            $diagnostics = $trace.Error.Result
            if ($trace.Process.ExitCode -ne 0 -or $diagnostics.Trim()) {
                throw "DTrace reported errors for '$($entry.Key)'. $diagnostics"
            }
            $changes[$entry.Key] = @(Import-Csv -LiteralPath $trace.Path | Where-Object result -eq 'changed').Count
        }
        return [pscustomobject]@{
            ExitCode = $exitCode
            TimedOut = !$finished
            StandardOutput = $stdout
            StandardError = $stderr
            Changed = $changes
        }
    } finally {
        if ($target) { $target.Dispose() }
        if ($completion) { $completion.Dispose() }
        foreach ($trace in $traces.Values) {
            if (!$trace.Process.HasExited) { $trace.Process.Kill() }
            $trace.Process.Dispose()
        }
    }
}

function Test-OutputSubstitution([string]$name, [object[]]$selectedRules) {
    $effectiveRuns = 0
    $failedRuns = 0
    for ($iteration = 1; $iteration -le $Repetitions; ++$iteration) {
        $run = Invoke-WorkloadRun "$name-$iteration" $selectedRules
        $allChanged = $true
        foreach ($rule in $selectedRules) {
            if ($run.Changed[$rule.Name] -eq 0) { $allChanged = $false }
        }
        if (!$allChanged) { continue }
        ++$effectiveRuns
        $passed = if ($run.TimedOut) { $false }
        elseif ($TestWorkload) { & $TestWorkload $run }
        else {
            $run.ExitCode -eq $baseline.ExitCode -and
                (Get-FileHash -LiteralPath $run.StandardOutput).Hash -eq $baselineOutput -and
                (Get-FileHash -LiteralPath $run.StandardError).Hash -eq $baselineError
        }
        if ($passed -isnot [bool]) { throw 'TestWorkload must return one Boolean.' }
        if (!$passed) { ++$failedRuns }
    }
    $recommendation = if ($failedRuns) { 'Output dependency detected' }
    elseif ($effectiveRuns -eq $Repetitions) { 'Substitute tested output' }
    else { 'Inconclusive' }
    return [pscustomobject]@{
        EffectiveRuns = $effectiveRuns
        FailedRuns = $failedRuns
        Recommendation = $recommendation
    }
}

function Get-ConflictingRules([object[]]$selectedRules) {
    for ($index = 0; $index -lt $selectedRules.Count; ++$index) {
        $left = $selectedRules[$index]
        for ($other = $index + 1; $other -lt $selectedRules.Count; ++$other) {
            $right = $selectedRules[$other]
            if ($left.Api -cne $right.Api -or $left.BufferArgument -ne $right.BufferArgument) { continue }
            if ($left.Contains('MatchArgument') -and $right.Contains('MatchArgument') -and
                $left.MatchArgument -eq $right.MatchArgument -and $left.MatchValue -ne $right.MatchValue) {
                continue
            }
            if ([uint64]$left.Offset -lt ([uint64]$right.Offset + $right.Width) -and
                [uint64]$right.Offset -lt ([uint64]$left.Offset + $left.Width)) {
                "$($left.Name), $($right.Name)"
            }
        }
    }
}

New-Item -ItemType Directory -Path $outputPath | Out-Null
if (!$TestWorkload) {
    $baseline = Invoke-WorkloadRun 'baseline' @()
    if ($baseline.TimedOut -or $baseline.ExitCode -ne 0) {
        throw 'The baseline workload failed. Inspect its output in the result directory.'
    }
    $baselineOutput = (Get-FileHash -LiteralPath $baseline.StandardOutput).Hash
    $baselineError = (Get-FileHash -LiteralPath $baseline.StandardError).Hash
}
$approved = @()
$reports = @(foreach ($rule in $rules) {
    $result = Test-OutputSubstitution "rule-$($rule.Name)" @($rule)
    if ($result.Recommendation -eq 'Substitute tested output') { $approved += $rule }
    [pscustomobject]@{
        Name = $rule.Name
        Api = $rule.Api
        EffectiveRuns = $result.EffectiveRuns
        FailedRuns = $result.FailedRuns
        Recommendation = $result.Recommendation
    }
})
$combined = if ($approved.Count -gt 1) {
    $conflicts = @(Get-ConflictingRules $approved)
    if ($conflicts.Count) {
        [pscustomobject]@{ Recommendation = 'Conflicting output rules'; Conflicts = $conflicts }
    } else {
        Test-OutputSubstitution 'combined' $approved
    }
}
$report = [pscustomobject]@{
    Rules = $reports
    Combined = $combined
}
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $outputPath 'report.json')
$report
