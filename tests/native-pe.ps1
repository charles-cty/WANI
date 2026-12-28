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
    # These names must resolve to the built-in Wine/WANI modules even when a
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
    if (!$result.ExitCode -or $result.Stderr -notmatch 'Missing Wine/WANI export user32.dll!MessageBoxW') {
        throw "Unsupported export did not fail through the Wine catalog. $($result.Stderr)"
    }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$build\native-pe-seh.exe") $root
    if ($result.ExitCode) { throw "Native SEH failed: $($result.ExitCode). $($result.Stderr)" }
    $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$root\native-pe-process.exe", '--workers', '4') + $options) $root
    if ($result.ExitCode) { throw "Native child process failed: $($result.ExitCode). $($result.Stderr)" }
    # A malformed main image must fail before entry.
    [IO.File]::WriteAllBytes("$root\invalid.exe", [byte[]](77, 90, 0, 0))
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$root\invalid.exe") $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'Native PE: Truncated DOS header') {
        throw "Malformed PE did not produce a loader error. $($result.Stderr)"
    }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$root\native-pe-test.exe", '--gas', '1') $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'requires a Wasm module') { throw 'Native PE accepted Wasm fuel' }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
