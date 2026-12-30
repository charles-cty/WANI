param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$image = Join-Path $env:SystemRoot 'System32\whoami.exe'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-whoami-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$root\en-US" | Out-Null
try {
    Copy-Item -LiteralPath $image -Destination "$root\whoami.exe"
    $satellite = Join-Path $env:SystemRoot 'System32\en-US\whoami.exe.mui'
    if (Test-Path -LiteralPath $satellite) { Copy-Item -LiteralPath $satellite -Destination "$root\en-US" }
    $image = "$root\whoami.exe"
    $options = @('run-pe', $image, '--memory-mib', '64', '--timeout-ms', '15000',
        '--mount-ro', 'C:\', $root, '--cwd', 'C:\')
    foreach ($suffix in @('', '/user', '/USER', '/groups', '/priv', '/all')) {
        $arguments = $options
        if ($suffix) { $arguments += @('--', $suffix) }
        $result = Invoke-TestProcess "$build\wani.exe" $arguments $build -CaptureOutput
        $text = [Text.Encoding]::UTF8.GetString($result.Stdout)
        if ($result.ExitCode -or $result.Stderr) {
            throw "whoami $suffix failed: $($result.ExitCode). $text $($result.Stderr)"
        }
        if (!$suffix -and $text.Trim() -cne 'workstation\user') { throw "Unexpected guest identity: $text" }
        if ($suffix -in @('/user', '/all') -and $text -notmatch 'S-1-5-21-0-0-0-1000') {
            throw "whoami did not report the guest SID: $text"
        }
        if ($suffix -in @('/groups', '/all') -and $text -notmatch 'S-1-5-32-544') {
            throw "whoami did not report the guest groups: $text"
        }
        if ($suffix -in @('/priv', '/all') -and $text -notmatch 'SeChangeNotifyPrivilege') {
            throw "whoami did not report the guest privilege: $text"
        }
    }
    $limited = Invoke-TestProcess "$build\wani.exe" @('run-pe', $image, '--memory-mib', '32',
        '--mount-ro', 'C:\', $root, '--cwd', 'C:\') $root -CaptureOutput
    if (!$limited.ExitCode -or $limited.Stderr -notmatch 'Guest DLL initialization failed: kernelbase.dll') {
        throw "NLS quota failure did not produce a loader diagnostic: $($limited.ExitCode). $($limited.Stderr)"
    }
    foreach ($command in @('whoami', 'whoami /all')) {
        $result = Invoke-TestProcess "$build\wani.exe" @('run-pe', $env:ComSpec, '--mount-ro', 'C:\', $root,
            '--cwd', 'C:\', '--workers', '4', '--', '/d', '/c', $command) $root -CaptureOutput
        $text = [Text.Encoding]::UTF8.GetString($result.Stdout)
        if ($result.ExitCode -or $result.Stderr -or
            ($command -eq 'whoami' -and $text.Trim() -cne 'workstation\user') -or
            ($command -ne 'whoami' -and $text -notmatch 'SeChangeNotifyPrivilege')) {
            throw "whoami child execution failed: $($result.ExitCode). $text $($result.Stderr)"
        }
    }
    $file = Get-Item -LiteralPath $image
    "WHOAMI`t$($file.VersionInfo.FileVersion)`t$((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash)"
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
