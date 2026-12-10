param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-streams-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
try {
    foreach ($mode in @('close', 'quota', 'broken', 'blocked', 'input', 'wait-input', 'ungranted', 'redirected')) {
        $start = [Diagnostics.ProcessStartInfo]::new("$BuildDirectory\wani.exe")
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.RedirectStandardInput = $mode -in @('input', 'wait-input', 'ungranted')
        foreach ($argument in @('run', "$BuildDirectory\win32\streams.wasm", '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\')) { $start.ArgumentList.Add($argument) }
        if ($mode -in @('input', 'wait-input')) { $start.ArgumentList.Add('--stdin') }
        if ($mode -eq 'ungranted') { $start.ArgumentList.Add('--console-input') }
        $timeout = switch ($mode) {
            'blocked' { '100' }
            'wait-input' { '1000' }
            default { '5000' }
        }
        foreach ($argument in @('--timeout-ms', $timeout, '--write-mib', '1', '--', $mode)) { $start.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::Start($start)
        $stdout = [IO.MemoryStream]::new()
        $stderr = [IO.MemoryStream]::new()
        try {
            $errorCopy = $process.StandardError.BaseStream.CopyToAsync($stderr)
            if ($mode -eq 'broken') { $process.StandardOutput.Close() }
            elseif ($mode -ne 'blocked') { $outputCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdout) }
            if ($mode -eq 'input') {
                $bytes = [byte[]](0, 255, 13, 10, 26, 128)
                $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
                $process.StandardInput.BaseStream.Dispose()
            }
            if (!$process.WaitForExit(10000)) { $process.Kill($true); throw "Stream test hung: $mode" }
            $errorCopy.GetAwaiter().GetResult()
            if ($mode -notin @('broken', 'blocked')) { $outputCopy.GetAwaiter().GetResult() }
            if ($mode -in @('blocked', 'wait-input')) {
                if ($process.ExitCode -eq 0 -or [Text.Encoding]::UTF8.GetString($stderr.ToArray()) -notmatch 'deadline exceeded') { throw "Blocked stream did not report deadline: $mode" }
                if ($mode -eq 'wait-input' -and [Text.Encoding]::ASCII.GetString($stdout.ToArray()) -cne 'ready') {
                    throw 'Guest did not reach the blocking read'
                }
            } else {
                if ($process.ExitCode) { throw "Stream check failed: $mode, $($process.ExitCode)" }
                if ($mode -eq 'quota' -and ($stdout.Length -ne 524288 -or $stderr.Length -ne 524288)) { throw 'Stream quota boundary mismatch' }
                if ($mode -eq 'close' -and ($stdout.Length -ne 0 -or [Text.Encoding]::UTF8.GetString($stderr.ToArray()) -cne 'closed')) { throw 'Closing stdout changed stderr' }
                if ($mode -eq 'broken' -and $stderr.Length) { throw 'Broken pipe added runtime diagnostic' }
                if ($mode -eq 'input' -and ([Convert]::ToHexString($stdout.ToArray()) -cne '00FF0D0A1A80' -or $stderr.Length)) {
                    throw 'Redirected input bytes differ'
                }
            }
        } finally { $stdout.Dispose(); $stderr.Dispose(); $process.Dispose() }
    }
    $disk = "$root\stream.bin"
    [IO.File]::WriteAllBytes($disk, [byte[]](0, 1, 2, 3, 255))
    $launcher = "$BuildDirectory\win32\console-native.exe"
    & $launcher --disk-input "$BuildDirectory\win32\streams-native.exe" $disk file
    if ($LASTEXITCODE) { throw "Native disk input check failed: $LASTEXITCODE" }
    foreach ($width in 32, 64) {
        $guest = "$BuildDirectory\win$width\streams.wasm"
        $arguments = @('--disk-input', "$BuildDirectory\wani.exe", $disk, 'run', $guest, '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\')
        & $launcher @arguments --stdin -- file
        if ($LASTEXITCODE) { throw "wasm$width disk input check failed: $LASTEXITCODE" }
        & $launcher @arguments -- ungranted
        if ($LASTEXITCODE) { throw "wasm$width received disk input without a grant: $LASTEXITCODE" }
    }
    foreach ($width in 32, 64) {
        $consoleArguments = @("$BuildDirectory\wani.exe", "$BuildDirectory\win$width\streams.wasm", "$root\input", "$root\output")
        & "$BuildDirectory\win32\console-native.exe" @consoleArguments
        if ($LASTEXITCODE) { throw "Console stream test failed at width $width`: $LASTEXITCODE" }
    }
    'Redirected streams, console output, stream quotas, closure, broken pipe, and deadlines passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
