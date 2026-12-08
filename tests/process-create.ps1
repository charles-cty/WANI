param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-process-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root, "$root\output" | Out-Null
try {
    foreach ($width in @(32, 64)) {
        foreach ($fixture in @('child-process', 'process-create')) {
            & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\$fixture.c" -OutputFile "$root\$fixture$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
        }
    }
    foreach ($parent in @(32, 64)) {
        foreach ($child in @(32, 64)) {
            "PROCESS`t$parent`t$child"
            Remove-Item -LiteralPath "$root\output\child-result.bin" -Force -ErrorAction SilentlyContinue
            & "$build\wani.exe" run "$root\process-create$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 64 --gas 50000000000 --timeout-ms 60000 -- "C:\child-process$child.wasm"
            if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\child-result.bin")) -cne '13804100FF') {
                throw 'Child process output differs.'
            }
        }
        foreach ($fuel in @(1, 2, 3)) {
            $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
            $start.UseShellExecute = $false
            $start.RedirectStandardError = $true
            foreach ($argument in @('run', "$root\process-create$parent.wasm", '--memory-mib', '64', '--gas', "$fuel")) {
                $start.ArgumentList.Add($argument)
            }
            $process = [Diagnostics.Process]::Start($start)
            try {
                $diagnostic = $process.StandardError.ReadToEndAsync()
                if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Low-fuel child-capable image timed out.' }
                if ($process.ExitCode -ne 1 -or $diagnostic.GetAwaiter().GetResult() -notmatch 'all fuel consumed') {
                    throw "Low-fuel child-capable image returned the wrong failure: $parent, $fuel."
                }
            } finally { $process.Dispose() }
        }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
