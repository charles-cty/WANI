param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process.ps1"
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-arguments-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
try {
    $runtime = "$BuildDirectory\wani.exe"
    $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600)
    $arguments = @('run', "$BuildDirectory\arguments.wasm", '--no-stdin', '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\',
        '--env', "WANI_FIRST=$unicode", '--env', 'WANI_EMPTY=', '--', '', 'two words', 'a"b\', $unicode, '--gas')
    $result = Invoke-TestProcess $runtime $arguments -CaptureOutput
    if ($result.ExitCode) { throw "Argument transport failed: $($result.ExitCode) $($result.Stderr)" }
    if ([Convert]::ToHexString($result.Stdout) -ne '00FF4F0A') { throw 'Binary stdout changed' }
    if ($result.Stderr -cne 'stderr') { throw 'Stderr changed or merged with stdout' }

    $module = "$BuildDirectory\argument_limits.wasm"
    $remaining = 65536 - [Text.Encoding]::UTF8.GetByteCount($module) - 2
    $wide = [string][char]0x0800 * [int][Math]::Floor($remaining / 3)
    $wide += 'x' * ($remaining % 3)
    foreach ($case in @('count-limit', 'count-over', 'bytes-limit', 'bytes-over')) {
        $arguments = @('run', $module, '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\', '--')
        if ($case.StartsWith('count')) {
            $count = if ($case -eq 'count-limit') { 1023 } else { 1024 }
            $arguments += @('') * $count
        } else {
            $arguments += if ($case -eq 'bytes-limit') { $wide } else { $wide + 'x' }
        }
        $result = Invoke-TestProcess $runtime $arguments
        if ($case.EndsWith('limit')) {
            if ($result.ExitCode) { throw "Exact argument limit rejected: $case, $($result.Stderr)" }
        } elseif (!$result.ExitCode -or $result.Stderr -notmatch 'Too many guest arguments|Guest arguments exceed byte limit') {
            throw "Argument overflow not rejected: $case, $($result.Stderr)"
        }
    }
    'UTF-8 argument transport and capacity checks passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
