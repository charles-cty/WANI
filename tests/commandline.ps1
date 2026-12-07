param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-commandline-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
try {
    foreach ($kind in @('native', 'wani')) {
        foreach ($mode in @('return', 'exit', 'terminate', 'terminate-handle', 'long')) {
            $executable = if ($kind -eq 'native') { "$BuildDirectory\win32\commandline-native.exe" } else { "$BuildDirectory\wani.exe" }
            $start = [Diagnostics.ProcessStartInfo]::new($executable)
            $start.WorkingDirectory = $root
            $start.UseShellExecute = $false
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600)
            if ($kind -eq 'wani') {
                foreach ($argument in @('run', "$BuildDirectory\win32\commandline.wasm", '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\')) { $start.ArgumentList.Add($argument) }
                $start.Environment['WANI_TEST_UNGRANTED'] = 'launcher only'
                if ($mode -eq 'return') {
                    foreach ($argument in @('--env', "WANI_TEST_STARTUP=$unicode = value", '--env', 'WANI_TEST_EMPTY=')) {
                        $start.ArgumentList.Add($argument)
                    }
                }
                $start.ArgumentList.Add('--')
            } elseif ($mode -eq 'return') {
                $start.Environment['WANI_TEST_STARTUP'] = "$unicode = value"
                $start.Environment['WANI_TEST_EMPTY'] = ''
            }
            if ($mode -eq 'return') {
                foreach ($argument in @('', 'two words', '--option', 'a"b\', $unicode)) { $start.ArgumentList.Add($argument) }
            } else {
                $start.ArgumentList.Add($mode)
                if ($mode -eq 'long') { $start.ArgumentList.Add([char]::ConvertFromUtf32(0x1f600) * 9000) }
            }
            $process = [Diagnostics.Process]::Start($start)
            $output = [IO.MemoryStream]::new()
            try {
                $copy = $process.StandardOutput.BaseStream.CopyToAsync($output)
                $errors = $process.StandardError.ReadToEndAsync()
                if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Command-line test timed out' }
                $copy.GetAwaiter().GetResult()
                $code = [BitConverter]::ToUInt32([BitConverter]::GetBytes($process.ExitCode), 0)
                $expectedCode = if ($mode -eq 'return') { 37 } elseif ($mode -eq 'long') { 0 } else { 0xf1234567u }
                $expectedOutput = if ($mode -eq 'return') { '00FF4F0A' } elseif ($mode -eq 'long') { '' } else { '6265666F7265' }
                $expectedErrors = if ($mode -eq 'return') { 'stderr' } else { '' }
                if ($code -ne $expectedCode) { throw "Incorrect $kind $mode exit code: $code" }
                if ([Convert]::ToHexString($output.ToArray()) -ne $expectedOutput) { throw "Incorrect $kind $mode stdout" }
                if ($errors.GetAwaiter().GetResult() -cne $expectedErrors) { throw "Incorrect $kind $mode stderr" }
                if (Test-Path -LiteralPath "$root\output\exit.tmp") { throw "Temporary file survived $kind $mode" }
                if (Test-Path -LiteralPath "$root\output\redirect.tmp") { throw "Redirection file survived $kind $mode" }
            } finally { $output.Dispose(); $process.Dispose() }
        }
    }
    'Native and WANI command-line interfaces match'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
