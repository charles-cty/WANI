param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [Parameter(Mandatory)][string]$Translator,
    [Parameter(Mandatory)][string]$Model,
    [Parameter(Mandatory)][string]$PeDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-pe-child-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root, "$root\output" | Out-Null
try {
    foreach ($pe in @(32,64)) { Copy-Item -LiteralPath "$PeDirectory\process-child$pe.exe" -Destination $root }
    [IO.File]::WriteAllBytes("$root\invalid.exe", [byte[]](0x4d,0x5a,0,0,0,0,0,0))
    foreach ($width in @(32,64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\pe-child-parent.c" -OutputFile "$root\parent$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
        foreach ($pe in @(32,64)) {
            foreach ($iteration in @(0,1)) {
                Remove-Item -LiteralPath "$root\output\pe-child.bin" -Force -ErrorAction SilentlyContinue
                "PE-CHILD`t$width`t$pe`t$iteration"
                & "$build\wani.exe" run "$root\parent$width.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 256 --gas 50000000000 --timeout-ms 600000 --translator $Translator --translation-model $Model --translation-cache "$root\cache" -- "C:\process-child$pe.exe"
                if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\pe-child.bin")) -cne '13804100FF') {
                    throw 'Translated child output differs.'
                }
                if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\pe-child-log.bin")) -cne 'FF00418013') {
                    throw 'Inherited PE child output differs.'
                }
            }
        }
        "PE-CHILD-ERROR`t$width`tmissing-compiler"
        & "$build\wani.exe" run "$root\parent$width.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 256 --gas 50000000000 --timeout-ms 30000 -- 'C:\process-child32.exe' unsupported
        "PE-CHILD-ERROR`t$width`tinvalid-image"
        & "$build\wani.exe" run "$root\parent$width.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 256 --gas 50000000000 --timeout-ms 30000 --translator $Translator --translation-model $Model --translation-cache "$root\cache" -- 'C:\invalid.exe' invalid
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
