# SPDX-License-Identifier: Apache-2.0
param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-native-pe-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$root\output" | Out-Null
try {
    Copy-Item -Path "$build\native-pe-test.exe", "$build\native-pe-delay.exe", "$build\native-pe-companion.dll", "$build\native-pe-missing.exe", "$build\native-pe-process.exe" -Destination $root
    Copy-Item -LiteralPath "$build\native-pe-companion.dll" -Destination "$root\native-pe-unused.dll"
    # These names must resolve to the packaged Wine modules even when a
    # conflicting image exists in the application directory.
    foreach ($name in @('ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'user32.dll')) {
        [IO.File]::WriteAllBytes("$root\$name", [byte[]](1, 2, 3))
    }
    $options = @('--mount-ro', 'C:\', $root, '--cwd', 'C:\', '--memory-mib', '64', '--timeout-ms', '15000')
    $writable = @('--mount', 'C:\output', "$root\output")
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$root\native-pe-test.exe") + $options + $writable) $root -CaptureOutput
    if ($result.ExitCode) { throw "Native PE failed: $($result.ExitCode). $($result.Stderr)" }
    $expected = [Text.Encoding]::ASCII.GetBytes("native PE through Wine and WANI`r`n")
    foreach ($file in @('win32.bin', 'nt.bin')) {
        $actual = [IO.File]::ReadAllBytes("$root\output\$file")
        if (![Linq.Enumerable]::SequenceEqual[byte]($expected, $actual)) { throw "$file differs from the expected bytes" }
    }
    if (![Linq.Enumerable]::SequenceEqual[byte]($expected, $result.Stdout)) { throw 'Native PE stdout differs' }
    Remove-Item -Path "$root\output\*" -Force
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$root\native-pe-delay.exe") + $options + $writable) $root -CaptureOutput
    if ($result.ExitCode -or ![Linq.Enumerable]::SequenceEqual[byte]($expected, $result.Stdout)) {
        throw "Delay-import execution failed: $($result.ExitCode). $($result.Stderr)"
    }
    Remove-Item -Path "$root\output\*" -Force
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$root\native-pe-test.exe") + $options) $root
    if ($result.ExitCode -ne 10 -or @(Get-ChildItem -LiteralPath "$root\output").Count) {
        throw "Native PE did not enforce the read-only mount: $($result.ExitCode). $($result.Stderr)"
    }
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$root\native-pe-missing.exe") + $options) $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'Missing PE export ntdll.dll!WaniMissingExport') {
        throw "Missing PE export did not produce a loader error. $($result.Stderr)"
    }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$build\native-pe-seh.exe") $root
    if ($result.ExitCode) { throw "Native SEH failed: $($result.ExitCode). $($result.Stderr)" }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$build\native-pe-runtime.exe", '--memory-mib', '64') $root
    if ($result.ExitCode) { throw "Wine PE exports failed: $($result.ExitCode). $($result.Stderr)" }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$build\native-pe-setjmp.exe") $root
    if ($result.ExitCode) { throw "Native setjmp failed: $($result.ExitCode). $($result.Stderr)" }
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$root\native-pe-process.exe", '--workers', '4') + $options) $root
    if ($result.ExitCode) { throw "Native child process failed: $($result.ExitCode). $($result.Stderr)" }
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', $env:ComSpec) + $options +
        @('--', '/d', '/c', 'echo', 'WANI_CMD_OK')) $root -CaptureOutput
    if ($result.ExitCode -or [Text.Encoding]::ASCII.GetString($result.Stdout) -cne "WANI_CMD_OK`r`n") {
        throw "Windows command processor failed: $($result.ExitCode). $($result.Stderr)"
    }
    # Enter the command loop and read commands from the inherited pipe.
    $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in (@('run-pe', $env:ComSpec) + $options + @('--', '/d', '/q'))) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.WriteLine('echo WANI_CMD_INPUT^_OK')
        $process.StandardInput.WriteLine('exit 37')
        $process.StandardInput.Close()
        if (!$process.WaitForExit(15000)) {
            $process.Kill($true)
            $process.WaitForExit()
            throw 'Windows command processor input timed out'
        }
        $text = $output.GetAwaiter().GetResult()
        $errorText = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 37 -or $text -notmatch 'WANI_CMD_INPUT_OK\r\n') {
            throw "Windows command processor input failed: $($process.ExitCode). $text $errorText"
        }
    } finally { $process.Dispose() }
    # A malformed main image must fail before entry.
    [IO.File]::WriteAllBytes("$root\invalid.exe", [byte[]](77, 90, 0, 0))
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$root\invalid.exe") $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'Native PE: Truncated DOS header') {
        throw "Malformed PE did not produce a loader error. $($result.Stderr)"
    }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$root\native-pe-test.exe", '--gas', '1') $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'requires a Wasm module') { throw 'Native PE accepted Wasm fuel' }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
