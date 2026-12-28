# SPDX-License-Identifier: Apache-2.0
param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
. "$PSScriptRoot\process.ps1"
$targets = @(
    @{ Mode = 'run'; Image = "$build\win32\streams.wasm" },
    @{ Mode = 'run'; Image = "$build\win64\streams.wasm" }
)
if (Test-Path -LiteralPath "$build\wani-worker-pe.exe") {
    $targets += @(
        @{ Mode = 'run-native'; Image = "$build\win32\streams-native.exe" },
        @{ Mode = 'run-pe'; Image = "$build\win32\streams-native.exe" }
    )
}
foreach ($obsolete in @('--stdin', '--console-input')) {
    $result = Invoke-TestProcess "$build\wani.exe" @('run', "$build\win32\streams.wasm", $obsolete, '--', 'ungranted') $build -CaptureOutput
    if (!$result.ExitCode -or $result.Stderr -notmatch 'Unknown option') {
        throw "Removed option was accepted: $obsolete"
    }
}
$result = Invoke-TestProcess "$build\wani.exe" @('run', "$build\standard-streams-missing.wasm", '--no-stderr') $build -CaptureOutput
if (!$result.ExitCode -or $result.Stderr -notmatch 'Cannot open WASM module') {
    throw 'Disabling guest stderr suppressed a broker error'
}
foreach ($target in $targets) {
    & "$build\win32\console-native.exe" --disk-input "$build\wani.exe" NUL $target.Mode $target.Image -- null-input
    if ($LASTEXITCODE) { throw "NUL input failed: $($target.Mode) $($target.Image), exit $LASTEXITCODE" }
    foreach ($disabled in 0..7) {
        $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
        $start.WorkingDirectory = $build
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        foreach ($argument in @($target.Mode, $target.Image, '--timeout-ms', '5000')) {
            $start.ArgumentList.Add($argument)
        }
        if ($disabled -band 1) { $start.ArgumentList.Add('--no-stdin') }
        if ($disabled -band 2) { $start.ArgumentList.Add('--no-stdout') }
        if ($disabled -band 4) { $start.ArgumentList.Add('--no-stderr') }
        foreach ($argument in @('--', "standard-$disabled")) { $start.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::Start($start)
        try {
            $output = $process.StandardOutput.ReadToEndAsync()
            $errors = $process.StandardError.ReadToEndAsync()
            if (!($disabled -band 1)) { $process.StandardInput.Write('in') }
            $process.StandardInput.Close()
            if (!$process.WaitForExit(10000)) {
                $process.Kill($true)
                $process.WaitForExit()
                throw "Standard stream test timed out: $($target.Image), mask $disabled"
            }
            $text = $output.GetAwaiter().GetResult()
            $errorText = $errors.GetAwaiter().GetResult()
            $expectedOutput = if ($disabled -band 2) { '' } else { 'out' }
            $expectedError = if ($disabled -band 4) { '' } else { 'err' }
            if ($process.ExitCode -or $text -cne $expectedOutput -or $errorText -cne $expectedError) {
                throw "Standard stream test failed: $($target.Mode) $($target.Image), mask $disabled, exit $($process.ExitCode), stdout '$text', stderr '$errorText'"
            }
        } finally { $process.Dispose() }
    }
}
