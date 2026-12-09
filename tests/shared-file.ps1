param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
$source = Split-Path $PSScriptRoot -Parent
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-shared-file-' + [guid]::NewGuid().ToString('N'))

function Start-Case([string]$Width, [string]$Role, [string]$Mode, [string]$Directory) {
    $exe = if ($Width -eq 'native') { "$build\shared-file-native.exe" } else { "$build\wani.exe" }
    $start = [Diagnostics.ProcessStartInfo]::new($exe)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $Directory
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $arguments = if ($Width -eq 'native') { @() } else {
        @('run', "$root\shared$Width.wasm", '--mount', 'C:\', $Directory, '--cwd', 'C:\',
            '--memory-mib', '32', '--timeout-ms', '20000', '--')
    }
    foreach ($argument in ($arguments + @($Role, $Mode))) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    return @{ Process = $process; Error = $process.StandardError.ReadToEndAsync() }
}

function Complete-Case($Case) {
    $process = $Case.Process
    $output = $process.StandardOutput.ReadToEndAsync()
    if (!$process.WaitForExit(25000)) { throw 'Shared file process timed out.' }
    $stdout = $output.GetAwaiter().GetResult()
    $stderr = $Case.Error.GetAwaiter().GetResult()
    if ($process.ExitCode -ne 0 -or $stdout -cne "PASS`r`n" -or $stderr) {
        throw "Shared file failed: code=$($process.ExitCode), stdout='$stdout', stderr='$stderr'"
    }
}

try {
    New-Item -ItemType Directory -Path $root | Out-Null
    foreach ($width in @(32,64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$PSScriptRoot\shared-file.c" -OutputFile "$root\shared$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
    }
    foreach ($width in @('native','32','64')) {
        $modes = if ($width -eq '32') { @('locks','locks-crash') } else { @('locks','mapping','locks-crash','mapping-crash') }
        foreach ($mode in $modes) {
            $directory = "$root\$width-$mode"
            New-Item -ItemType Directory -Path $directory | Out-Null
            $cases = [Collections.Generic.List[object]]::new()
            try {
                $operation = $mode.Replace('-crash', '')
                $owner = Start-Case $width 'owner' $operation $directory
                $cases.Add($owner)
                $ready = $owner.Process.StandardOutput.ReadLineAsync()
                if (!$ready.Wait(20000) -or $ready.Result -cne 'READY') { throw 'Owner did not become ready.' }
                $peer = Start-Case $width 'peer' $operation $directory
                $cases.Add($peer)
                Complete-Case $peer
                if ($mode.EndsWith('-crash')) {
                    $owner.Process.Kill($true)
                    $owner.Process.WaitForExit()
                } else {
                    [IO.File]::WriteAllText("$directory\release", '')
                    Complete-Case $owner
                }
                $recovered = Start-Case $width 'recover' $operation $directory
                $cases.Add($recovered)
                Complete-Case $recovered
                $bytes = [IO.File]::ReadAllBytes("$directory\shared.bin")
                if ($bytes[0] -ne 0x41 -or $bytes[1] -ne 0xa7 -or $bytes[2] -ne 0x81) { throw 'Shared file data differs.' }
                Write-Host "Shared file $width $mode passed."
            } finally {
                foreach ($case in $cases) {
                    if (!$case.Process.HasExited) { $case.Process.Kill($true); $case.Process.WaitForExit() }
                    $case.Process.Dispose()
                }
            }
        }
    }
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
