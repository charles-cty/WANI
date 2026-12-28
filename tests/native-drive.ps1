param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-drive-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $reference = Invoke-TestProcess "$build\native-drive.exe" @() $root -CaptureOutput
    if ($reference.ExitCode -or $reference.Stdout.Length -ne 20) {
        throw "Windows drive reference failed: $($reference.ExitCode). $($reference.Stderr)"
    }
    $options = @('--mount-ro', 'C:\', $root, '--cwd', 'C:\', '--timeout-ms', '15000')
    foreach ($drive in @('C:\', 'I:\')) {
        $mapped = @('--mount-ro', $drive, $root, '--cwd', $drive, '--timeout-ms', '15000')
        $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$build\native-drive.exe") + $mapped) $root -CaptureOutput
        if ($result.ExitCode -or ![Linq.Enumerable]::SequenceEqual[byte]($reference.Stdout, $result.Stdout)) {
            throw "Drive metadata differs from Windows at ${drive}: $($result.ExitCode). $($result.Stderr)"
        }
        $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$build\native-drive.exe") + $mapped + @('--', 'shared')) $root
        if ($result.ExitCode) { throw "Shared drive entry failed: $($result.ExitCode). $($result.Stderr)" }
    }
    $removable = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Removable' -and $_.IsReady })
    foreach ($volume in $removable) {
        $reference = Invoke-TestProcess "$build\native-drive.exe" @() $volume.RootDirectory.FullName -CaptureOutput
        $mapped = @('--mount-ro', 'I:\', $volume.RootDirectory.FullName, '--cwd', 'I:\')
        $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', "$build\native-drive.exe") + $mapped) $root -CaptureOutput
        if ($reference.ExitCode -or $result.ExitCode -or
            ![Linq.Enumerable]::SequenceEqual[byte]($reference.Stdout, $result.Stdout)) {
            throw "Removable volume differs from Windows: $($volume.Name). $($result.Stderr)"
        }
    }
    if (!$removable.Count) { Write-Host 'No ready removable volume; physical removable-media check skipped.' }
    Copy-Item -LiteralPath "$build\native-pe-process.exe" -Destination "$root\probe.exe"
    New-Item -ItemType Directory -Path "$root\bin" | Out-Null
    Copy-Item -LiteralPath "$root\probe.exe" -Destination "$root\bin\path-probe.exe"
    foreach ($command in @('probe child', 'probe.exe child', '.\probe.exe child', 'C:\probe.exe child',
        'set PATH=C:\bin&&path-probe child')) {
        $result = Invoke-TestProcess "$build\wani.exe" (@('run-pe', $env:ComSpec) + $options +
            @('--mount-ro', 'C:\Windows', $env:SystemRoot, '--', '/d', '/c', $command)) $root -CaptureOutput
        if ($result.ExitCode -ne 7) {
            throw "Command search failed for ${command}: $($result.ExitCode). $([Text.Encoding]::UTF8.GetString($result.Stdout)) $($result.Stderr)"
        }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
