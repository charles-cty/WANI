param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-streams-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
try {
    foreach ($mode in @('close', 'quota', 'broken', 'blocked')) {
        $start = [Diagnostics.ProcessStartInfo]::new("$BuildDirectory\wani.exe")
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        foreach ($argument in @('run', "$BuildDirectory\win32\streams.wasm", "$root\input", "$root\output")) { $start.ArgumentList.Add($argument) }
        $timeout = if ($mode -eq 'blocked') { '100' } else { '5000' }
        foreach ($argument in @('--timeout-ms', $timeout, '--write-mib', '1', '--', $mode)) { $start.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::Start($start)
        $stdout = [IO.MemoryStream]::new()
        $stderr = [IO.MemoryStream]::new()
        try {
            $errorCopy = $process.StandardError.BaseStream.CopyToAsync($stderr)
            if ($mode -eq 'broken') { $process.StandardOutput.Close() }
            elseif ($mode -ne 'blocked') { $outputCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdout) }
            if (!$process.WaitForExit(10000)) { $process.Kill($true); throw "Stream test hung: $mode" }
            $errorCopy.GetAwaiter().GetResult()
            if ($mode -notin @('broken', 'blocked')) { $outputCopy.GetAwaiter().GetResult() }
            if ($mode -eq 'blocked') {
                if ($process.ExitCode -eq 0 -or [Text.Encoding]::UTF8.GetString($stderr.ToArray()) -notmatch 'deadline exceeded') { throw 'Blocked stdout did not report deadline' }
            } else {
                if ($process.ExitCode) { throw "Stream check failed: $mode, $($process.ExitCode)" }
                if ($mode -eq 'quota' -and ($stdout.Length -ne 524288 -or $stderr.Length -ne 524288)) { throw 'Stream quota boundary mismatch' }
                if ($mode -eq 'close' -and ($stdout.Length -ne 0 -or [Text.Encoding]::UTF8.GetString($stderr.ToArray()) -cne 'closed')) { throw 'Closing stdout changed stderr' }
                if ($mode -eq 'broken' -and $stderr.Length) { throw 'Broken pipe added runtime diagnostic' }
            }
        } finally { $stdout.Dispose(); $stderr.Dispose(); $process.Dispose() }
    }
    'Stream quotas, closure, broken pipe, and blocked-output deadline passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
