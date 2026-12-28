param([Parameter(Mandatory)][string]$BuildDirectory, [string[]]$Backends = @())
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$Backends = @($Backends | ForEach-Object { $_.Split(',') })
$PSNativeCommandUseErrorActionPreference = $true
. "$PSScriptRoot\backends.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-crt-' + [guid]::NewGuid().ToString('N'))

function Invoke-CrtCase([string]$Executable, [string[]]$Arguments, [string]$Directory) {
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $Directory
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) { $process.Kill($true); throw 'CRT case timed out.' }
        return @{
            Code = $process.ExitCode
            Output = $stdout.GetAwaiter().GetResult()
            Error = $stderr.GetAwaiter().GetResult()
        }
    } finally { $process.Dispose() }
}

try {
    $targets = if ($Backends.Count) { $Backends } else { Get-WaniTestBackends $build }
    foreach ($mode in @('', 'return', 'exit', 'immediate', 'signal-default', 'signal-reset')) {
        $expectedCode = switch ($mode) { '' { 0 } 'return' { 43 } 'exit' { 37 } 'immediate' { 41 } 'signal-default' { 3 } 'signal-reset' { 3 } }
        $expectedOutput = switch ($mode) {
            '' { "CRT checks passed`r`n" }
            'immediate' { '' }
            'signal-default' { '' }
            'signal-reset' { '' }
            default { "buffered`r`ncallback`r`n" }
        }
        foreach ($width in $targets) {
            $directory = Join-Path $root "$width-$mode"
            New-Item -ItemType Directory -Path "$directory\output" -Force | Out-Null
            [string[]]$applicationArguments = @()
            if ($mode) { $applicationArguments = @($mode) }
            if ($width -eq 'windows-reference') {
                $result = Invoke-CrtCase "$build\win32\crt-native.exe" $applicationArguments $directory
            } else {
                if ($width -eq 'wani-native') { $modeName = 'run-native'; $image = "$build\crt-wani.exe" }
                elseif ($width -eq 'wani-native-pe') { $modeName = 'run-pe'; $image = "$build\crt-pe.exe" }
                else { $modeName = 'run'; $image = "$build\win$($width.Substring(4))\crt.wasm" }
                $arguments = @($modeName, $image, '--memory-mib', '64',
                    '--mount', 'C:\', $directory, '--cwd', 'C:\', '--timeout-ms', '20000')
                if ($applicationArguments.Count) { $arguments += @('--') + $applicationArguments }
                $result = Invoke-CrtCase "$build\wani.exe" $arguments $directory
            }
            if ($result.Code -ne $expectedCode -or $result.Output -cne $expectedOutput -or $result.Error) {
                throw "CRT $width '$mode': code=$($result.Code), stdout='$($result.Output)', stderr='$($result.Error)'"
            }
            if (!$mode) {
                if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$directory\output\crt.bin")) -cne '00FF0D0A8007' -or
                    [Convert]::ToHexString([IO.File]::ReadAllBytes("$directory\output\crt-text.txt")) -cne '610D0A620D0A') {
                    throw "CRT $width file contents differ."
                }
            }
        }
    }
    'CRT integration passed for all configured backends.'
} finally { if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force } }
