param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-arguments-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
try {
    $start = [Diagnostics.ProcessStartInfo]::new("$BuildDirectory\wani.exe")
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600)
    foreach ($argument in @('run', "$BuildDirectory\arguments.wasm", "$root\input", "$root\output",
        '--env', "WANI_FIRST=$unicode", '--env', 'WANI_EMPTY=', '--', '', 'two words', 'a"b\', $unicode, '--gas')) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = [IO.MemoryStream]::new()
        $copy = $process.StandardOutput.BaseStream.CopyToAsync($output)
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Argument test timed out' }
        if ($process.ExitCode) { throw "Argument transport failed: $($process.ExitCode)" }
        $copy.GetAwaiter().GetResult()
        if ([Convert]::ToHexString($output.ToArray()) -ne '00FF4F0A') { throw 'Binary stdout changed' }
        if ($errors.GetAwaiter().GetResult() -cne 'stderr') { throw 'Stderr changed or merged with stdout' }
        $output.Dispose()
    } finally { $process.Dispose() }
    'UTF-8 argument transport and capacity checks passed'
    $module = "$BuildDirectory\argument_limits.wasm"
    $remaining = 65536 - [Text.Encoding]::UTF8.GetByteCount($module) - 2
    $wide = [string][char]0x0800 * [int][Math]::Floor($remaining / 3)
    $wide += 'x' * ($remaining % 3)
    foreach ($case in @('count-limit', 'count-over', 'bytes-limit', 'bytes-over')) {
        $start = [Diagnostics.ProcessStartInfo]::new("$BuildDirectory\wani.exe")
        $start.UseShellExecute = $false
        $start.RedirectStandardError = $true
        foreach ($argument in @('run', $module, "$root\input", "$root\output", '--')) { $start.ArgumentList.Add($argument) }
        if ($case.StartsWith('count')) {
            $count = if ($case -eq 'count-limit') { 1023 } else { 1024 }
            for ($index = 0; $index -lt $count; ++$index) { $start.ArgumentList.Add('') }
        } else {
            $value = if ($case -eq 'bytes-limit') { $wide } else { $wide + 'x' }
            $start.ArgumentList.Add($value)
        }
        $process = [Diagnostics.Process]::Start($start)
        try {
            $errors = $process.StandardError.ReadToEndAsync()
            if (!$process.WaitForExit(15000)) { $process.Kill($true); throw "Argument limit test hung: $case" }
            $message = $errors.GetAwaiter().GetResult()
            if ($case.EndsWith('limit')) {
                if ($process.ExitCode -ne 0) { throw "Exact argument limit rejected: $case, $message" }
            } else {
                if ($process.ExitCode -eq 0 -or $message -notmatch 'Too many guest arguments|Guest arguments exceed byte limit') {
                    throw "Argument overflow not rejected: $case, $message"
                }
            }
        } finally { $process.Dispose() }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
