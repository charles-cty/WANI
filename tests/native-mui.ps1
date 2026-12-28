# SPDX-License-Identifier: Apache-2.0
param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-mui test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$root\listing\child" -Force | Out-Null
try {
    & python.exe "$PSScriptRoot\mui-fixtures.py" $root
    if ($LASTEXITCODE) { throw 'Cannot create MUI fixtures' }
    Copy-Item -LiteralPath "$build\native-mui.exe" -Destination $root
    $result = Invoke-TestProcess "$root\native-mui.exe" @() $root -CaptureOutput
    if ($result.ExitCode) { throw "Windows MUI reference failed: $($result.ExitCode). $($result.Stderr)" }
    $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', "$root\native-mui.exe",
        '--mount-ro', 'C:\', $root, '--cwd', 'C:\') $root -CaptureOutput
    if ($result.ExitCode) { throw "MUI resources failed: $($result.ExitCode). $($result.Stderr)" }
    # Windows places the command processor's messages in a separate MUI file.
    [IO.File]::WriteAllText("$root\listing\marker.txt", 'mui')
    $windows = [Environment]::GetFolderPath('Windows')
    $base = @('run-pe', $env:ComSpec, '--mount-ro', 'C:\', $root, '--cwd', 'C:\listing')
    foreach ($command in @('ver', 'dir')) {
        $result = Invoke-TestProcess "$build\wani.exe" ($base + @('--mount-ro', 'C:\Windows', $windows,
            '--', '/d', '/c', $command)) $root -CaptureOutput
        $text = [Text.Encoding]::UTF8.GetString($result.Stdout)
        if ($result.ExitCode -or $text -match 'Message 0x[0-9a-f]+ not found' -or
            ($command -eq 'ver' -and $text -notmatch 'Microsoft Windows \[Version ') -or
            ($command -eq 'dir' -and ($text -notmatch '<DIR>' -or
             $text -notmatch 'marker.txt' -or $text -notmatch 'Directory of C:\\listing'))) {
            throw "Command processor MUI failed: $($result.ExitCode). $text $($result.Stderr)"
        }
    }
    if (Test-Path -LiteralPath "$root\Windows") { throw 'Nested mount created a host placeholder' }
    # Reading the selected EXE does not grant access to host resource files.
    $result = Invoke-TestProcess "$build\wani.exe" ($base + @('--', '/d', '/c', 'ver')) $root -CaptureOutput
    if ([Text.Encoding]::UTF8.GetString($result.Stdout) -notmatch 'Message 0x2350 not found') {
        throw 'Command processor read an unmounted MUI file'
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
