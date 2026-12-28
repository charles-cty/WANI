param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-titles-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    Copy-Item -LiteralPath "$build\native-console-title.exe" -Destination $root
    $reference = Invoke-TestProcess "$root\native-console-title.exe" @() $root -CaptureOutput
    if ($reference.ExitCode) { throw "Windows title reference failed: $($reference.ExitCode). $($reference.Stderr)" }
    $base = @('run-pe', "$root\native-console-title.exe", '--mount-ro', 'C:\', $root, '--cwd', 'C:\', '--timeout-ms', '20000')
    $actual = Invoke-TestProcess "$build\wani.exe" $base $root -CaptureOutput
    if ($actual.ExitCode -or ![Linq.Enumerable]::SequenceEqual[byte]($reference.Stdout, $actual.Stdout)) {
        [IO.File]::WriteAllBytes("$build\console-title-reference.bin", $reference.Stdout)
        [IO.File]::WriteAllBytes("$build\console-title-actual.bin", $actual.Stdout)
        throw "Console title reference differs: $($actual.ExitCode). $($actual.Stderr)"
    }
    foreach ($mode in @('ioctl', 'parent')) {
        $actual = Invoke-TestProcess "$build\wani.exe" ($base + @('--', $mode)) $root -TimeoutMilliseconds 25000 -CaptureOutput
        if ($actual.ExitCode) { throw "Console title ${mode} failed: $($actual.ExitCode). $($actual.Stderr)" }
    }
    $actual = Invoke-TestProcess "$build\wani.exe" ($base + @('--no-stdin', '--no-stdout', '--no-stderr', '--', 'basic')) $root
    if ($actual.ExitCode) { throw "Console association depends on standard handles: $($actual.ExitCode)" }
    $actual = Invoke-TestProcess "$build\console-title-host.exe" @('--titles-without-console',
        "$build\wani.exe", "$root\native-console-title.exe") $root -TimeoutMilliseconds 20000
    if ($actual.ExitCode) { throw "Broker without console failed: $($actual.ExitCode). $($actual.Stderr)" }
    $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in @('run-pe', $env:ComSpec, '--mount-ro', 'C:\', $root,
        '--mount-ro', 'C:\Windows', $env:SystemRoot, '--timeout-ms', '20000', '--', '/d', '/q')) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.WriteLine('echo WANI_TITLE_CMD_OK')
        $process.StandardInput.WriteLine('exit 37')
        $process.StandardInput.Close()
        if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Interactive title test timed out' }
        $text = $output.GetAwaiter().GetResult()
        $errorText = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 37 -or $text -notmatch 'WANI_TITLE_CMD_OK' -or $errorText -match 'Not enough memory') {
            throw "Interactive title initialization failed: $($process.ExitCode). $text $errorText"
        }
    } finally { $process.Dispose() }
    Write-Host 'WANI-TITLES-PASSED'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
