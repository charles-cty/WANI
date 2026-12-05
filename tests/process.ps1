# SPDX-License-Identifier: Apache-2.0
function Invoke-TestProcess {
    param(
        [Parameter(Mandatory)][string]$Executable,
        [string[]]$Arguments,
        [string]$Directory,
        [int]$TimeoutMilliseconds = 15000,
        [switch]$CaptureOutput
    )
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    if ($Directory) { $start.WorkingDirectory = $Directory }
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $CaptureOutput.IsPresent
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    $bytes = [IO.MemoryStream]::new()
    try {
        $errors = $process.StandardError.ReadToEndAsync()
        if ($CaptureOutput) { $copy = $process.StandardOutput.BaseStream.CopyToAsync($bytes) }
        if (!$process.WaitForExit($TimeoutMilliseconds)) {
            $process.Kill($true)
            $process.WaitForExit()
            throw "Test process timed out: $Executable"
        }
        if ($CaptureOutput) { $null = $copy.GetAwaiter().GetResult() }
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            Stdout = $bytes.ToArray()
            Stderr = $errors.GetAwaiter().GetResult()
        }
    } finally { $bytes.Dispose(); $process.Dispose() }
}
