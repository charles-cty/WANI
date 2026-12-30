param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$Runtime
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-win32-test-' + [guid]::NewGuid().ToString('N'))

function Invoke-Application([string]$Executable, [string[]]$Arguments, [string]$Directory) {
    $result = Invoke-TestProcess $Executable $Arguments $Directory
    if ($result.ExitCode) { throw "Win32 application failed: $Executable $Directory exit=$($result.ExitCode) $($result.Stderr)" }
}

function New-ApplicationFixture([string]$Directory, [string]$Case) {
    New-Item -ItemType Directory "$Directory\input", "$Directory\output" | Out-Null
    [IO.File]::WriteAllBytes("$Directory\input\input.bin", [byte[]](97,66,0,122,255))
    [IO.File]::WriteAllBytes("$Directory\input\large.bin", $large)
    if ($Case -eq 'file-operations') {
        [IO.File]::WriteAllText("$Directory\output\lifecycle.bin", 'before')
        [IO.File]::SetLastWriteTimeUtc("$Directory\input\large.bin", [DateTime]::new(2021, 7, 9, 0, 0, 0, [DateTimeKind]::Utc))
        [IO.File]::SetAttributes("$Directory\input\large.bin", 'Hidden, Archive')
    }
}

function Read-ApplicationOutput([string]$Directory, [string]$Case, [bool]$Guest) {
    $output = "$Directory\output"
    $files = @(Get-ChildItem -LiteralPath $output -Recurse -File -Force)
    $clockZone = $null
    $pathCombinations = $null
    if ($Case -eq 'nt-files') {
        $clockZone = (Get-FileHash -LiteralPath "$output\clock-zone.bin").Hash
        $files = @($files | Where-Object FullName -ne "$output\clock-zone.bin")
    } elseif ($Case -eq 'win32-tests') {
        $pathCombinations = (Get-FileHash -LiteralPath "$output\path-combinations.bin").Hash
        $files = @($files | Where-Object Name -ne 'path-combinations.bin')
    } elseif ($Case -eq 'file-operations') {
        $generated = @(Get-ChildItem -LiteralPath "$directory\output" -Filter 'gen*.tmp' -File)
        if ($generated.Count -ne 1 -or $generated[0].Length -ne 0) {
            throw "Temporary file was not created empty in the $directory run"
        }
        $copy = Get-Item -LiteralPath "$directory\output\tree\child\copy.bin" -Force
        $source = Get-Item -LiteralPath "$directory\input\large.bin" -Force
        if ((Get-FileHash -LiteralPath $copy.FullName).Hash -ne (Get-FileHash -LiteralPath $source.FullName).Hash -or
            $copy.LastWriteTimeUtc -ne $source.LastWriteTimeUtc -or
            !($copy.Attributes -band [IO.FileAttributes]::Hidden)) {
            throw "File copy results differ from the source in the $directory run"
        }
        if ((Get-FileHash -LiteralPath "$directory\output\progress.bin").Hash -ne
            (Get-FileHash -LiteralPath $source.FullName).Hash -or
            (Get-FileHash -LiteralPath "$directory\output\narrow.bin").Hash -ne
            (Get-FileHash -LiteralPath "$directory\input\input.bin").Hash -or
            !(Test-Path -LiteralPath "$directory\output\stopped.bin" -PathType Leaf) -or
            (Test-Path -LiteralPath "$directory\output\canceled.bin")) {
            throw "File copy progress or cancellation differs in the $directory run"
        }
        if ($Guest -and (Get-Item -LiteralPath "$directory\output\stopped.bin" -Force).Length -ne 0) {
            throw 'The guest wrote data after the initial progress callback stopped the copy'
        }
        $files = @($files | Where-Object {
            $_.FullName -ne "$output\tree\child\copy.bin" -and
            $_.Name -notin 'progress.bin', 'narrow.bin', 'stopped.bin' -and $_.Name -notlike 'gen*.tmp'
        })
    }
    [pscustomobject]@{ Output = $output; Files = $files; ClockZone = $clockZone; PathCombinations = $pathCombinations }
}

try {
    $large = [byte[]]::new(131077)
    for ($index = 0; $index -lt $large.Length; ++$index) { $large[$index] = ($index * 29 + 7) % 256 }
    foreach ($case in @('uppercase', 'win32-tests', 'file-operations', 'nt-files')) {
        $directory = "$root\$case-native"
        New-ApplicationFixture $directory $case
        Invoke-Application "$BuildDirectory\win32\$case-native.exe" @() $directory
        $native = Read-ApplicationOutput $directory $case $false
        foreach ($width in 32, 64) {
            $directory = "$root\$case-wasm$width"
            New-ApplicationFixture $directory $case
            $arguments = @('run', "$BuildDirectory\win$width\$case.wasm", '--mount-ro', 'C:\', "$directory", '--mount', 'C:\output', "$directory\output", '--mount-ro', 'I:\', "$directory\input", '--mount', 'O:\', "$directory\output", '--cwd', 'C:\')
            if ($case -eq 'win32-tests') { $arguments += '--memory-mib', '64' }
            Invoke-Application $Runtime $arguments $directory
            $guest = Read-ApplicationOutput $directory $case $true
            if ($guest.ClockZone -cne $native.ClockZone) { throw "Time zone records differ in wasm$width" }
            if ($guest.PathCombinations -cne $native.PathCombinations) { throw "Path combinations differ in wasm$width" }
            if ($native.Files.Count -ne 1 -or $guest.Files.Count -ne 1) { throw 'Unexpected output count' }
            $nativePath = [IO.Path]::GetRelativePath($native.Output, $native.Files[0].FullName)
            $guestPath = [IO.Path]::GetRelativePath($guest.Output, $guest.Files[0].FullName)
            if ($nativePath -cne $guestPath) { throw 'Output path mismatch' }
            if ((Get-FileHash $native.Files[0].FullName).Hash -ne (Get-FileHash $guest.Files[0].FullName).Hash) {
                throw 'Native/guest output mismatch'
            }
            if ($case -eq 'uppercase') {
                if ([Convert]::ToHexString([IO.File]::ReadAllBytes($guest.Files[0].FullName)) -ne '4142005AFF') {
                    throw 'Incorrect uppercase output'
                }
            } elseif ($case -eq 'nt-files') {
                if ([Convert]::ToHexString([IO.File]::ReadAllBytes($guest.Files[0].FullName)) -ne '61626321') {
                    throw 'Explicit-offset or append content differs'
                }
                if ($native.Files[0].LastWriteTimeUtc -ne $guest.Files[0].LastWriteTimeUtc) {
                    throw 'Native and guest local-time conversions differ'
                }
            } elseif ($case -eq 'file-operations') {
                if ($guestPath -cne 'tree\child\positions.bin') { throw 'Nested output missing' }
                if ([Convert]::ToHexString([IO.File]::ReadAllBytes($guest.Files[0].FullName)) -ne '61625859000021') {
                    throw 'Seek, overwrite, truncate, or extension content differs'
                }
                $expectedWriteTime = [DateTime]::new(2020, 2, 29, 0, 0, 0, [DateTimeKind]::Utc)
                if ($native.Files[0].LastWriteTimeUtc -ne $expectedWriteTime -or
                    $guest.Files[0].LastWriteTimeUtc -ne $expectedWriteTime) {
                    throw 'Output last-write time did not persist'
                }
            } else {
                $bytes = [IO.File]::ReadAllBytes($guest.Files[0].FullName)
                if ($bytes.Length -ne 131077) { throw 'Large write truncated' }
                for ($index = 0; $index -lt $bytes.Length; ++$index) {
                    if ($bytes[$index] -ne (($index * 17 + 3) % 256)) { throw "Binary output mismatch at $index" }
                }
            }
        }
    }
    foreach ($width in 32, 64) {
        $policy = Join-Path $root "policy$width"
        New-Item -ItemType Directory "$policy\input", "$policy\output" | Out-Null
        [IO.File]::WriteAllBytes("$policy\input\input.bin", [byte[]](97,66,0,122,255))
        $boundaryDirectory = "$policy\input"
        for ($component = 0; $component -lt 10; ++$component) {
            $boundaryDirectory = Join-Path $boundaryDirectory ([string][char]0x03a9 * 200)
            [IO.Directory]::CreateDirectory($boundaryDirectory) | Out-Null
        }
        [IO.File]::WriteAllText((Join-Path $boundaryDirectory ('a' * 77)), 'X')
        Invoke-Application $Runtime @('run', "$BuildDirectory\win$width\win32-policy.wasm", '--mount-ro', 'C:\', "$policy", '--mount', 'C:\output', "$policy\output", '--mount-ro', 'I:\', "$policy\input", '--mount', 'O:\', "$policy\output", '--cwd', 'C:\') $policy
        if (@(Get-ChildItem "$policy\output" -File).Count) { throw 'Denied operation created output' }
        if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$policy\input\input.bin")) -cne '6142007AFF') {
            throw 'Denied operation changed input'
        }
        $quota = Join-Path $root "quota$width"
        New-Item -ItemType Directory "$quota\input", "$quota\output" | Out-Null
        [IO.File]::WriteAllBytes("$quota\input\large.bin", [byte[]]::new(1MB + 1))
        Invoke-Application $Runtime @('run', "$BuildDirectory\win$width\file-operations.wasm", '--mount-ro', 'C:\', "$quota", '--mount', 'C:\output', "$quota\output", '--mount-ro', 'I:\', "$quota\input", '--mount', 'O:\', "$quota\output", '--cwd', 'C:\',
            '--write-mib', '1', '--', 'quota') $quota
        if ((Get-Item -LiteralPath "$quota\output\partial.bin").Length -ne 1MB) {
            throw 'Copy exceeded the write quota or lost an earlier successful transfer'
        }
    }
    'Native, wasm32, and wasm64 Win32 application checks passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
