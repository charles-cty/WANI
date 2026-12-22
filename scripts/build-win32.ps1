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
    '-O2', '-ffreestanding', '-fno-builtin', '-matomics', '-mbulk-memory', '-fshort-wchar', '-D_WIN32', '-DWIN32_LEAN_AND_MEAN',
    '-DWINE_NO_DEBUG_MSGS', '-DWINE_NO_TRACE_MSGS', '-DCOM_NO_WINDOWS_H', '-ffunction-sections', '-fdata-sections',
    "-I$OutputDirectory\generated\include\msvcrt", "-I$OutputDirectory\generated\include", "-I$source\guest", "-I$source\src", "-I$OutputDirectory\generated")
if ($AddressBits -eq 64) {
    $flags += '-D_WIN64'
}
$flags += $abiFlags
$wineSources = "$OutputDirectory\generated\dlls"
$wineUnits = @("$wineSources\kernelbase\file.c", "$wineSources\kernelbase\volume.c", "$wineSources\kernelbase\memory.c",
    "$wineSources\kernelbase\process.c", "$wineSources\kernelbase\sync.c", "$wineSources\kernelbase\path.c", "$wineSources\kernelbase\string.c", "$wineSources\bcryptprimitives\main.c",
    "$wineSources\ntdll\actctx.c")
$guestUnits = @("$source\guest\nt.c",
    "$source\guest\start.c", "$source\guest\entry.c", "$source\guest\error.c", "$source\guest\memory.c", "$source\guest\process.c",
    "$source\guest\thread.c", "$source\guest\file-policy.c", "$source\guest\pe.c", "$source\guest\crt.c",
    "$source\guest\crt-thread.c", "$source\guest\crt-signals.c", "$source\guest\crt-float.c", "$source\guest\crt-format.c",
    "$source\guest\nls.c", "$source\guest\nt-nls.c", "$source\guest\token.c", "$source\guest\wnf.c", "$source\guest\nt-compat.c", "$source\guest\version.c",
    "$source\guest\rtl-path.c", "$source\guest\rtl-strings.c", "$source\guest\image.c",
    "$source\guest\parameters.c", "$source\guest\console.c",
    "$source\guest\modules.c", "$source\guest\format.c", "$source\guest\activation.c",
    "$source\guest\debug.c", "$source\guest\child.c", "$source\guest\pipe.c", "$source\guest\device.c", "$source\guest\mountmgr.c", "$source\guest\condrv.c", "$source\guest\event.c", "$source\guest\timer.c", "$source\guest\completion.c", "$source\guest\factory.c", "$source\guest\async.c", "$source\guest\apc.c", "$source\guest\locks.c", "$source\guest\pool.c", "$source\guest\alpc.c", "$source\guest\registry.c")
$objects = @()
foreach ($unit in ($wineUnits + $guestUnits)) {
    $name = [IO.Path]::GetFileNameWithoutExtension($unit)
    $internal = @()
    if ($unit -in $wineUnits) {
        if ($name -eq 'main') { $name = 'bcryptprimitives' }
        $name = "wine-$name"
        $internal = @('-D__WINESRC__', '-include', "$source\guest\wine-platform.h")
    } elseif ($name -in @('nt', 'process')) {
        $internal = @('-D__WINESRC__')
    } elseif ($name -in @('crt-thread', 'crt-signals', 'crt-format')) {
        $internal = @('-D__WINESRC__', '-D_CORECRT_BUILD', '-D_MSVCR_VER=140', "-I$OutputDirectory\generated\dlls\msvcrt")
    }
    $object = Join-Path $OutputDirectory "$name.o"
    & $compiler @flags @internal -c $unit -o $object
    $objects += $object
}
foreach ($unit in Get-Content -LiteralPath "$source\sdk\crt-sources.txt") {
    $name = $unit.Replace('/', '-').Replace('.c', '')
    $object = Join-Path $OutputDirectory "$name.o"
    $internal = @()
    if ($unit -eq 'dlls/msvcrt/main.c') { $internal = @('-DDllMain=wani_crt_dll_main') }
    & $compiler @flags @internal -D__WINESRC__ -D_CORECRT_BUILD -D_MSVCR_VER=140 `
        "-I$OutputDirectory\generated\dlls\msvcrt" `
        -include "$source\guest\crt-platform.h" -c "$OutputDirectory\generated\$unit" -o $object
    $objects += $object
}
$mathSources = Get-Content -LiteralPath "$OutputDirectory\generated\libs\musl\Makefile.in"
foreach ($line in $mathSources) {
    if ($line -notmatch '^\s+(src/\S+\.c)') { continue }
    $unit = $Matches[1]
    $name = 'musl-' + $unit.Replace('/', '-').Replace('.c', '')
    $object = Join-Path $OutputDirectory "$name.o"
    & $compiler @flags -D_ACRTIMP= -D_NO_CRT_MATH_INLINE `
        "-I$OutputDirectory\generated\libs\musl\src\internal" "-I$OutputDirectory\generated\libs\musl\arch\generic" `
        -c "$OutputDirectory\generated\libs\musl\$unit" -o $object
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
foreach ($application in @(@('control-events', "$source\tests\control-events.c"), @('crt', "$source\tests\crt.c"), @('directory-policy', "$source\tests\directory-policy.c"), @('nt-directory', "$source\tests\nt-directory.c"), @('directory', "$source\tests\directory.c"), @('scan', "$source\examples\win32\scan.c"), @('nt-files', "$source\tests\nt-files.c"), @('file-operations', "$source\tests\file-operations.c"), @('uppercase', "$source\examples\win32\uppercase.c"), @('win32-tests', "$source\tests\win32.c"), @('win32-policy', "$source\tests\win32-policy.c"), @('commandline', "$source\tests\commandline.c"), @('streams', "$source\tests\streams.c"))) {
    & "$PSScriptRoot\compile-win32.ps1" -SourceFiles $application[1] -OutputFile "$OutputDirectory\$($application[0]).wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk -AddressBits $AddressBits -ClangExecutable $ClangExecutable
}
& "$PSScriptRoot\compile-win32.ps1" -SourceFiles "$source\tests\nt-compat.c" -OutputFile "$OutputDirectory\nt-compat.wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk -AddressBits $AddressBits -ClangExecutable $ClangExecutable
