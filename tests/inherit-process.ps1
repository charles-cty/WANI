param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-inherit-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root, "$root\output" | Out-Null
try {
    foreach ($width in @(32,64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\inherit-process.c" -OutputFile "$root\inherit$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
    }
    foreach ($mode in @('all','list')) {
        Push-Location -LiteralPath $root
        try { & "$build\inherit-process-native.exe" "$build\inherit-process-native.exe" $mode }
        finally { Pop-Location }
        if ([IO.File]::ReadAllText("$root\output\child-log.bin") -cne 'child') { throw 'Native child output differs.' }
        foreach ($parent in @(32,64)) {
            foreach ($child in @(32,64)) {
                Remove-Item -LiteralPath "$root\output\inherited.bin", "$root\output\child-log.bin" -Force
                "INHERIT`t$parent`t$child`t$mode"
                & "$build\wani.exe" run "$root\inherit$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 64 --gas 50000000000 --timeout-ms 30000 -- "C:\inherit$child.wasm" $mode
                if ([IO.File]::ReadAllText("$root\output\child-log.bin") -cne 'child') { throw 'Guest child output differs.' }
                $actual = [IO.File]::ReadAllBytes("$root\output\inherited.bin")
                if ($actual.Length -ne 32 -or $actual[11] -ne 0xa7 -or $actual[12] -ne 0x81) { throw 'Inherited file output differs.' }
            }
        }
    }
    $inputBytes = [byte[]]::new(32)
    foreach ($index in 0..31) { $inputBytes[$index] = [byte](($index * 37 + 0x13) % 256) }
    [IO.File]::WriteAllBytes("$root\input.bin", $inputBytes)
    foreach ($width in @(32,64)) {
        "INHERIT-INPUT`t$width"
        & "$build\win32\console-native.exe" --disk-input "$build\wani.exe" "$root\input.bin" run "$root\inherit$width.wasm" --stdin --mount 'C:\' $root --cwd 'C:\' --memory-mib 64 --gas 50000000000 --timeout-ms 30000 -- "C:\inherit$width.wasm" list stdin
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
