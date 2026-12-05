param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$Runtime,
    [string]$NativeDirectory = $BuildDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-win32-test-' + [guid]::NewGuid().ToString('N'))
function Invoke-Application([string]$Executable, [string[]]$Arguments, [string]$Directory) {
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.WorkingDirectory = $Directory
    $start.UseShellExecute = $false
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Win32 application timed out' }
        $message = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode) { throw "Win32 application failed: $Executable, exit $($process.ExitCode), $message" }
    } finally { $process.Dispose() }
}
try {
    foreach ($case in @('uppercase', 'win32-tests', 'file-operations', 'nt-files')) {
        foreach ($kind in @('native', 'wani')) {
            $directory = Join-Path $root "$case-$kind"
            New-Item -ItemType Directory "$directory\input", "$directory\output" | Out-Null
            [IO.File]::WriteAllBytes("$directory\input\input.bin", [byte[]](97,66,0,122,255))
            $large = [byte[]]::new(131077)
            for ($index = 0; $index -lt $large.Length; ++$index) { $large[$index] = ($index * 29 + 7) % 256 }
            [IO.File]::WriteAllBytes("$directory\input\large.bin", $large)
            if ($case -eq 'file-operations') {
                [IO.File]::WriteAllText("$directory\output\lifecycle.bin", 'before')
                [IO.File]::SetLastWriteTimeUtc("$directory\input\large.bin",
                    [DateTime]::new(2021, 7, 9, 0, 0, 0, [DateTimeKind]::Utc))
                [IO.File]::SetAttributes("$directory\input\large.bin", 'Hidden, Archive')
            }
            if ($kind -eq 'native') {
                Invoke-Application "$NativeDirectory\$case-native.exe" @() $directory
            } else {
                $arguments = @('run', "$BuildDirectory\$case.wasm", "$directory\input", "$directory\output")
                if ($case -eq 'win32-tests') { $arguments += '--memory-mib', '3' }
                Invoke-Application $Runtime $arguments $directory
            }
        }
        $nativeOutput = "$root\$case-native\output"
        $guestOutput = "$root\$case-wani\output"
        $nativeFiles = @(Get-ChildItem $nativeOutput -Recurse -File -Force)
        $guestFiles = @(Get-ChildItem $guestOutput -Recurse -File -Force)
        if ($case -eq 'nt-files') {
            if ((Get-FileHash -LiteralPath "$nativeOutput\clock-zone.bin").Hash -cne
                (Get-FileHash -LiteralPath "$guestOutput\clock-zone.bin").Hash) {
                throw 'Native and guest time zone records differ'
            }
            $nativeFiles = @($nativeFiles | Where-Object FullName -ne "$nativeOutput\clock-zone.bin")
            $guestFiles = @($guestFiles | Where-Object FullName -ne "$guestOutput\clock-zone.bin")
        }
        if ($case -eq 'file-operations') {
            foreach ($kind in @('native', 'wani')) {
                $generated = @(Get-ChildItem -LiteralPath "$root\$case-$kind\output" -Filter 'gen*.tmp' -File)
                if ($generated.Count -ne 1 -or $generated[0].Length -ne 0) {
                    throw "Temporary file was not created empty in the $kind run"
                }
                $copy = Get-Item -LiteralPath "$root\$case-$kind\output\tree\child\copy.bin" -Force
                $source = Get-Item -LiteralPath "$root\$case-$kind\input\large.bin" -Force
                if ((Get-FileHash -LiteralPath $copy.FullName).Hash -ne (Get-FileHash -LiteralPath $source.FullName).Hash -or
                    $copy.LastWriteTimeUtc -ne $source.LastWriteTimeUtc -or
                    !($copy.Attributes -band [IO.FileAttributes]::Hidden)) {
                    throw "File copy results differ from the source in the $kind run"
                }
                $folder = "$root\$case-$kind"
                if ((Get-FileHash -LiteralPath "$folder\output\progress.bin").Hash -ne
                    (Get-FileHash -LiteralPath $source.FullName).Hash -or
                    (Get-FileHash -LiteralPath "$folder\output\narrow.bin").Hash -ne
                    (Get-FileHash -LiteralPath "$folder\input\input.bin").Hash -or
                    !(Test-Path -LiteralPath "$folder\output\stopped.bin" -PathType Leaf) -or
                    (Test-Path -LiteralPath "$folder\output\canceled.bin")) {
                    throw "File copy progress or cancellation differs in the $kind run"
                }
                if ($kind -eq 'wani' -and (Get-Item -LiteralPath "$folder\output\stopped.bin" -Force).Length -ne 0) {
                    throw 'The guest wrote data after the initial progress callback stopped the copy'
                }
            }
            $nativeFiles = @($nativeFiles | Where-Object {
                $_.FullName -ne "$nativeOutput\tree\child\copy.bin" -and
                $_.Name -notin 'progress.bin', 'narrow.bin', 'stopped.bin' -and $_.Name -notlike 'gen*.tmp'
            })
            $guestFiles = @($guestFiles | Where-Object {
                $_.FullName -ne "$guestOutput\tree\child\copy.bin" -and
                $_.Name -notin 'progress.bin', 'narrow.bin', 'stopped.bin' -and $_.Name -notlike 'gen*.tmp'
            })
        }
        if ($nativeFiles.Count -ne 1 -or $guestFiles.Count -ne 1) { throw 'Unexpected output count' }
        $nativePath = [IO.Path]::GetRelativePath($nativeOutput, $nativeFiles[0].FullName)
        $guestPath = [IO.Path]::GetRelativePath($guestOutput, $guestFiles[0].FullName)
        if ($nativePath -cne $guestPath) { throw 'Output path mismatch' }
        if ((Get-FileHash $nativeFiles[0].FullName).Hash -ne (Get-FileHash $guestFiles[0].FullName).Hash) {
            throw 'Native/guest output mismatch'
        }
        if ($case -eq 'uppercase') {
            if ([Convert]::ToHexString([IO.File]::ReadAllBytes($guestFiles[0].FullName)) -ne '4142005AFF') {
                throw 'Incorrect uppercase output'
            }
        } elseif ($case -eq 'nt-files') {
            if ([Convert]::ToHexString([IO.File]::ReadAllBytes($guestFiles[0].FullName)) -ne '61626321') {
                throw 'Explicit-offset or append content differs'
            }
            if ($nativeFiles[0].LastWriteTimeUtc -ne $guestFiles[0].LastWriteTimeUtc) {
                throw 'Native and guest local-time conversions differ'
            }
        } elseif ($case -eq 'file-operations') {
            if ($guestPath -cne 'tree\child\positions.bin') { throw 'Nested output missing' }
            if ([Convert]::ToHexString([IO.File]::ReadAllBytes($guestFiles[0].FullName)) -ne '61625859000021') {
                throw 'Seek, overwrite, truncate, or extension content differs'
            }
            $expectedWriteTime = [DateTime]::new(2020, 2, 29, 0, 0, 0, [DateTimeKind]::Utc)
            if ($nativeFiles[0].LastWriteTimeUtc -ne $expectedWriteTime -or
                $guestFiles[0].LastWriteTimeUtc -ne $expectedWriteTime) {
                throw 'Output last-write time did not persist'
            }
        } else {
            $bytes = [IO.File]::ReadAllBytes($guestFiles[0].FullName)
            if ($bytes.Length -ne 131077) { throw 'Large write truncated' }
            for ($index = 0; $index -lt $bytes.Length; ++$index) {
                if ($bytes[$index] -ne (($index * 17 + 3) % 256)) { throw "Binary output mismatch at $index" }
            }
        }
    }
    $policy = Join-Path $root 'policy'
    New-Item -ItemType Directory "$policy\input", "$policy\output" | Out-Null
    [IO.File]::WriteAllBytes("$policy\input\input.bin", [byte[]](97,66,0,122,255))
    $boundaryDirectory = "$policy\input"
    for ($component = 0; $component -lt 10; ++$component) {
        $boundaryDirectory = Join-Path $boundaryDirectory ([string][char]0x03a9 * 200)
        [IO.Directory]::CreateDirectory($boundaryDirectory) | Out-Null
    }
    [IO.File]::WriteAllText((Join-Path $boundaryDirectory ('a' * 86)), 'X')
    Invoke-Application $Runtime @('run', "$BuildDirectory\win32-policy.wasm", "$policy\input", "$policy\output") $policy
    if (@(Get-ChildItem "$policy\output" -File).Count) { throw 'Denied operation created output' }
    if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$policy\input\input.bin")) -cne '6142007AFF') {
        throw 'Denied operation changed input'
    }
    $quota = Join-Path $root 'quota'
    New-Item -ItemType Directory "$quota\input", "$quota\output" | Out-Null
    [IO.File]::WriteAllBytes("$quota\input\large.bin", [byte[]]::new(1MB + 1))
    Invoke-Application $Runtime @('run', "$BuildDirectory\file-operations.wasm", "$quota\input", "$quota\output",
        '--write-mib', '1', '--', 'quota') $quota
    if ((Get-Item -LiteralPath "$quota\output\partial.bin").Length -ne 1MB) {
        throw 'Copy exceeded the write quota or lost an earlier successful transfer'
    }
    'Native and WANI Win32 application checks passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
