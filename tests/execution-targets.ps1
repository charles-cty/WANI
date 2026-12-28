# SPDX-License-Identifier: Apache-2.0
param([Parameter(Mandatory)][string]$BuildDirectory)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-targets-' + [guid]::NewGuid().ToString('N'))
$runtime = "$build\wani.exe"
$inputFile = "$root\input\input.bin"
$outputFile = "$root\output\output.bin"

function Test-UppercaseTarget([string]$Mode, [string]$Image, [string]$Mount,
    [string[]]$Options, [int]$ExitCode, [int]$Length) {
    [IO.File]::Delete($outputFile)
    $arguments = @($Mode, $Image, '--mount-ro', 'C:\', $root, $Mount, 'C:\output', "$root\output",
        '--memory-mib', '64', '--timeout-ms', '30000') + $Options
    $result = Invoke-TestProcess $runtime $arguments $root -TimeoutMilliseconds 35000
    if ($result.ExitCode -ne $ExitCode) {
        throw "$Image $Mount $Options returned $($result.ExitCode), expected $ExitCode. $($result.Stderr)"
    }
    if (!$Length) {
        if ([IO.File]::Exists($outputFile)) { throw "$Image created a file without a grant" }
        return
    }
    $actual = [IO.File]::ReadAllBytes($outputFile)
    if ($actual.Length -ne $Length -or ![Linq.Enumerable]::SequenceEqual[byte](
        $actual, [Linq.Enumerable]::Take[byte]($expected, $Length))) {
        throw "$Image output differs from the Windows reference"
    }
}

try {
    New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
    $data = [byte[]]::new(1MB + 113)
    [Random]::new(27).NextBytes($data)
    [IO.File]::WriteAllBytes($inputFile, $data)
    $reference = Invoke-TestProcess "$build\win32\uppercase-native.exe" @() $root
    if ($reference.ExitCode) { throw "Windows reference failed. $($reference.Stderr)" }
    $expected = [IO.File]::ReadAllBytes($outputFile)
    if ($expected.Length -ne $data.Length) { throw 'Invalid reference length' }
    foreach ($target in 'wasm32', 'wasm64', 'wani-native', 'wani-native-pe') {
        if ($target -eq 'wani-native') {
            $mode = 'run-native'
            $image = "$build\uppercase-wani.exe"
        } elseif ($target -eq 'wani-native-pe') {
            $mode = 'run-pe'
            $image = "$build\win32\uppercase-native.exe"
        } else {
            $mode = 'run'
            $image = "$build\win$($target.Substring(4))\uppercase.wasm"
        }
        Test-UppercaseTarget $mode $image '--mount' @() 0 $expected.Length
        Test-UppercaseTarget $mode $image '--mount-ro' @() 2 0
        # The complete native CRT retains a handle before the application's opens.
        $handleFailure = if ($target -in @('wani-native', 'wani-native-pe')) { 1 } else { 2 }
        Test-UppercaseTarget $mode $image '--mount' @('--handles', '1') $handleFailure 0
        Test-UppercaseTarget $mode $image '--mount' @('--write-mib', '1') 4 1MB
        if (![Linq.Enumerable]::SequenceEqual[byte]($data, [IO.File]::ReadAllBytes($inputFile))) {
            throw "$image changed the read-only input"
        }
    }
    $image = "$build\uppercase-wani.exe"
    $invalid = Invoke-TestProcess $runtime @('run-native', $image, '--gas', '1') $root
    if (!$invalid.ExitCode -or $invalid.Stderr -notmatch 'requires a Wasm module') {
        throw 'Native execution accepted a Wasm fuel limit'
    }
    Copy-Item -LiteralPath $image -Destination "$root\copied-native.exe"
    Test-UppercaseTarget 'run-native' "$root\copied-native.exe" '--mount' @() 0 $expected.Length
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
