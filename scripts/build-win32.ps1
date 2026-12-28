param(
    [Parameter(Mandatory)][string]$WineDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet(32, 64)][int]$AddressBits = 32,
    [string]$ZigExecutable = 'zig.exe',
    [string]$ClangExecutable = $env:WANI_CLANG
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$zig = (Get-Command $ZigExecutable -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$source = Split-Path $PSScriptRoot -Parent
$compiler = "$WasiSdkDirectory\bin\clang.exe"
$cAbi = 'wasm'
$abiFlags = @()
if ($AddressBits -eq 64 -and $ClangExecutable) {
    $compiler = (Get-Command $ClangExecutable -CommandType Application -ErrorAction Stop).Source
    $abiFlags = @('-Xclang', '-target-abi', '-Xclang', 'llp64')
    $macros = & $compiler --target=wasm64-unknown-unknown @abiFlags -dM -E -x c NUL
    if ($macros -notcontains '#define __WANI_LLP64__ 1' -or
        $macros -notcontains '#define __SIZEOF_LONG__ 4' -or $macros -notcontains '#define __SIZEOF_POINTER__ 8') {
        throw 'The compiler must provide the WANI LLP64 C data model.'
    }
    $cAbi = 'llp64'
}
& "$PSScriptRoot\prepare-wine.ps1" -WineDirectory $WineDirectory -OutputDirectory "$OutputDirectory\generated"
& uv.exe run --no-project python "$source\sdk\embed-nls.py" "$WineDirectory\nls" "$OutputDirectory\generated\wani-nls-data.h"
$flags = @("--target=wasm$AddressBits-unknown-unknown", '-nostdlibinc',
    '-O2', '-ffreestanding', '-fno-builtin', '-matomics', '-mbulk-memory', '-fshort-wchar', '-D_WIN32', '-DWANI_GUEST', '-DWIN32_LEAN_AND_MEAN',
    '-DWINE_NO_DEBUG_MSGS', '-DWINE_NO_TRACE_MSGS', '-DCOM_NO_WINDOWS_H', '-ffunction-sections', '-fdata-sections',
    "-I$OutputDirectory\generated\include\msvcrt", "-I$OutputDirectory\generated\include", "-I$source\guest", "-I$source\src", "-I$OutputDirectory\generated")
if ($AddressBits -eq 64) {
    $flags += '-D_WIN64'
}
$flags += $abiFlags
$plan = & uv.exe run --no-project python "$source\sdk\build-plan.py" --source $source `
    --generated "$OutputDirectory\generated" --backend "wasm$AddressBits" | ConvertFrom-Json
$objects = @()
foreach ($unit in $plan) {
    $object = Join-Path $OutputDirectory "$($unit.name).o"
    [string[]]$unitFlags = $unit.flags
    & $compiler @flags @unitFlags -c $unit.source -o $object
    $objects += $object
}
$sdk = Join-Path $OutputDirectory 'sdk'
New-Item -ItemType Directory -Force "$sdk\lib" | Out-Null
Set-Content -LiteralPath "$sdk\c-abi.txt" -Value $cAbi -Encoding ascii
Copy-Item -LiteralPath "$OutputDirectory\generated\include" -Destination $sdk -Recurse -Force
Copy-Item -LiteralPath "$source\guest\wani-sdk.h" -Destination "$sdk\include\wani-sdk.h" -Force
Copy-Item -LiteralPath "$source\guest\wani-nt.h" -Destination "$sdk\include\wani-nt.h" -Force
Copy-Item -LiteralPath "$source\guest\pe.h" -Destination "$sdk\include\wani-pe.h" -Force
Copy-Item -LiteralPath "$source\guest\crt-domain.h" -Destination "$sdk\include\crt-domain.h" -Force
& cl.exe /nologo /W4 /WX "$source\sdk\pe\catalog.c" "/Fe:$OutputDirectory\pe-catalog.exe" "/Fo:$OutputDirectory\pe-catalog.obj"
& "$OutputDirectory\pe-catalog.exe" | Set-Content -LiteralPath "$OutputDirectory\pe-overrides.json" -Encoding utf8NoBOM
$archive = "$OutputDirectory\wani-win32.a"
if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
& "$WasiSdkDirectory\bin\llvm-ar.exe" rcs $archive @objects
Move-Item -LiteralPath $archive -Destination "$sdk\lib\wani-win32.a" -Force
& $zig build-lib -target "wasm$AddressBits-freestanding" -mcpu=baseline+atomics+bulk_memory `
    -O ReleaseFast -fstrip -fcompiler-rt "-femit-bin=$sdk\lib\wani-compiler-rt.a"
& "$WasiSdkDirectory\bin\llvm-ar.exe" qLs "$sdk\lib\wani-win32.a" "$sdk\lib\wani-compiler-rt.a"
& uv.exe run --no-project python "$source\sdk\pe\discover.py" --archive "$sdk\lib\wani-win32.a" `
    --wine $WineDirectory --generated "$OutputDirectory\generated" --output $sdk `
    --base "$OutputDirectory\pe-overrides.json" --address-bits $AddressBits `
    --clang $compiler --c-abi $cAbi --nm "$WasiSdkDirectory\bin\llvm-nm.exe" `
    --linker "$WasiSdkDirectory\bin\wasm-ld.exe" --zig $zig
$bridgeTarget = if ($cAbi -eq 'llp64') { 'wasm64-windows-gnu' } else { "wasm$AddressBits-freestanding" }
& $zig build-obj -target $bridgeTarget -mcpu=baseline+atomics+bulk_memory -O ReleaseFast `
    "-femit-bin=$OutputDirectory\pe-bridge.o" --dep pe-types --dep manifest --dep names --dep sdk_names `
    "-Mroot=$source\sdk\pe\bridge.zig" -target $bridgeTarget `
    "-Mpe-types=$sdk\pe-types.zig" "-Mmanifest=$sdk\pe-auto.tsv" "-Mnames=$sdk\pe-names.tsv" "-Msdk_names=$sdk\sdk-names.tsv"
& "$WasiSdkDirectory\bin\llvm-ar.exe" r "$sdk\lib\wani-win32.a" "$OutputDirectory\pe-bridge.o"
New-Item -ItemType Directory -Force "$sdk\licenses" | Out-Null
Copy-Item -LiteralPath "$OutputDirectory\generated\COPYING.LIB" -Destination "$sdk\licenses\Wine-LGPL-2.1.txt" -Force
Copy-Item -LiteralPath "$OutputDirectory\generated\libs\musl\COPYRIGHT" -Destination "$sdk\licenses\musl-COPYRIGHT.txt" -Force
$zigRoot = Split-Path $zig -Parent
Copy-Item -LiteralPath "$zigRoot\LICENSE" -Destination "$sdk\licenses\Zig-LICENSE.txt" -Force
foreach ($application in @(@('native-sdk', "$source\tests\native-sdk.c"), @('control-events', "$source\tests\control-events.c"), @('crt', "$source\tests\crt.c"), @('directory-policy', "$source\tests\directory-policy.c"), @('nt-directory', "$source\tests\nt-directory.c"), @('directory', "$source\tests\directory.c"), @('scan', "$source\examples\win32\scan.c"), @('nt-files', "$source\tests\nt-files.c"), @('file-operations', "$source\tests\file-operations.c"), @('uppercase', "$source\examples\win32\uppercase.c"), @('win32-tests', "$source\tests\win32.c"), @('win32-policy', "$source\tests\win32-policy.c"), @('commandline', "$source\tests\commandline.c"), @('streams', "$source\tests\streams.c"))) {
    & "$PSScriptRoot\compile-win32.ps1" -SourceFiles $application[1] -OutputFile "$OutputDirectory\$($application[0]).wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk -AddressBits $AddressBits -ClangExecutable $ClangExecutable
}
& "$PSScriptRoot\compile-win32.ps1" -SourceFiles "$source\tests\nt-compat.c" -OutputFile "$OutputDirectory\nt-compat.wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk -AddressBits $AddressBits -ClangExecutable $ClangExecutable
& "$PSScriptRoot\compile-win32.ps1" -SourceFiles "$source\tests\machine-guest.c" -OutputFile "$OutputDirectory\machine-guest.wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk -AddressBits $AddressBits -ClangExecutable $ClangExecutable
