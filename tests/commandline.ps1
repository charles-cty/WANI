param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-commandline-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
try {
    foreach ($kind in @('native', 'wani')) {
        $executable = if ($kind -eq 'native') { "$BuildDirectory\win32\commandline-native.exe" } else { "$BuildDirectory\wani.exe" }
        $start = [Diagnostics.ProcessStartInfo]::new($executable)
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        if ($kind -eq 'wani') {
            foreach ($argument in @('run', "$BuildDirectory\win32\commandline.wasm", "$root\input", "$root\output", '--')) { $start.ArgumentList.Add($argument) }
        }
        $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600)
        foreach ($argument in @('', 'two words', '--option', 'a"b\', $unicode)) { $start.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::Start($start)
        $output = [IO.MemoryStream]::new()
        try {
            $copy = $process.StandardOutput.BaseStream.CopyToAsync($output)
            $errors = $process.StandardError.ReadToEndAsync()
            if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Command-line test timed out' }
            $copy.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 37) { throw "Incorrect $kind application exit: $($process.ExitCode)" }
            if ([Convert]::ToHexString($output.ToArray()) -ne '00FF4F0A') { throw "Incorrect $kind binary stdout" }
            if ($errors.GetAwaiter().GetResult() -cne 'stderr') { throw "Incorrect $kind stderr" }
        } finally { $output.Dispose(); $process.Dispose() }
    }
    'Native and WANI command-line interfaces match'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
