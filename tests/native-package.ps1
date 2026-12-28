param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-package-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$root\wine" | Out-Null
try {
    Copy-Item -LiteralPath "$build\wani.exe" -Destination $root
    $manifest = [IO.File]::ReadAllText("$build\wine\native-package.sha256")
    $identity = ($manifest -split '\r?\n')[0]
    $manifestPath = "$root\wine\native-package.sha256"
    [IO.File]::WriteAllText($manifestPath, "wrong`n")
    $result = Invoke-TestProcess "$root\wani.exe" @('run-pe', "$build\native-sdk-test.exe") $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'build identities differ') {
        throw "Mismatched package identity was accepted: $($result.Stderr)"
    }
    [IO.File]::WriteAllBytes("$root\wine\changed.dll", [byte[]](77, 90))
    [IO.File]::WriteAllText($manifestPath, "$identity`n$('0' * 64) changed.dll`n")
    $result = Invoke-TestProcess "$root\wani.exe" @('run-pe', "$build\native-sdk-test.exe") $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'file identity mismatch: changed.dll') {
        throw "Changed package bytes were accepted: $($result.Stderr)"
    }
    $digest = (Get-FileHash -LiteralPath "$root\wine\changed.dll" -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($manifestPath, "$identity`n$digest changed.dll`n")
    [IO.File]::WriteAllBytes("$root\wine\extra.dll", [byte[]](77, 90))
    $result = Invoke-TestProcess "$root\wani.exe" @('run-pe', "$build\native-sdk-test.exe") $root
    if (!$result.ExitCode -or $result.Stderr -notmatch 'Unlisted DLL') {
        throw "An unlisted DLL was accepted: $($result.Stderr)"
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
