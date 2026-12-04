param(
    [Parameter(Mandatory)][string]$WineDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet(32, 64)][int]$AddressBits = 32
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$source = Split-Path $PSScriptRoot -Parent
& "$PSScriptRoot\prepare-wine.ps1" -WineDirectory $WineDirectory -OutputDirectory "$OutputDirectory\generated"
$flags = @('--target=wasm32-wasip1', "--sysroot=$WasiSdkDirectory\share\wasi-sysroot",
    '-O2', '-ffreestanding', '-matomics', '-mbulk-memory', '-fshort-wchar', '-D_WIN32', '-DWIN32_LEAN_AND_MEAN',
    '-DWINE_NO_DEBUG_MSGS', '-DWINE_NO_TRACE_MSGS', '-DCOM_NO_WINDOWS_H', '-ffunction-sections', '-fdata-sections',
    "-I$OutputDirectory\generated\include", "-I$source\guest", "-I$source\src")
if ($AddressBits -eq 64) {
    $flags[0] = '--target=wasm64-unknown-unknown'
    $flags[1] = '-nostdlibinc'
    $flags += @('-D_WIN64', '-D_NO_CRT_STDIO_INLINE', '-isystem', "$OutputDirectory\generated\include\msvcrt")
}
$units = @("$OutputDirectory\generated\wine-file.c", "$OutputDirectory\generated\wine-volume.c",
    "$OutputDirectory\generated\wine-memory.c", "$OutputDirectory\generated\wine-process.c",
    "$OutputDirectory\generated\wine-sync.c", "$OutputDirectory\generated\wine-bcryptprimitives.c", "$source\guest\nt.c",
    "$source\guest\start.c", "$source\guest\error.c", "$source\guest\memory.c", "$source\guest\process.c",
    "$source\guest\thread.c")
$objects = @()
foreach ($unit in $units) {
    $object = Join-Path $OutputDirectory ([IO.Path]::GetFileNameWithoutExtension($unit) + '.o')
    $internal = @()
    $name = [IO.Path]::GetFileName($unit)
    if ($name -like 'wine-*.c') { $internal = @('-D__WINESRC__', '-include', "$source\guest\wine-platform.h") }
    if ($name -in @('nt.c', 'process.c')) { $internal = @('-D__WINESRC__') }
    & "$WasiSdkDirectory\bin\clang.exe" @flags @internal -c $unit -o $object
    $objects += $object
}
$sdk = Join-Path $OutputDirectory 'sdk'
New-Item -ItemType Directory -Force "$sdk\lib" | Out-Null
Copy-Item -LiteralPath "$OutputDirectory\generated\include" -Destination $sdk -Recurse -Force
& "$WasiSdkDirectory\bin\llvm-ar.exe" rcs "$sdk\lib\wani-win32.a" @objects
foreach ($application in @(@('directory-policy', "$source\tests\directory-policy.c"), @('nt-directory', "$source\tests\nt-directory.c"), @('directory', "$source\tests\directory.c"), @('scan', "$source\examples\win32\scan.c"), @('nt-files', "$source\tests\nt-files.c"), @('file-operations', "$source\tests\file-operations.c"), @('uppercase', "$source\examples\win32\uppercase.c"), @('win32-tests', "$source\tests\win32.c"), @('win32-policy', "$source\tests\win32-policy.c"), @('commandline', "$source\tests\commandline.c"), @('streams', "$source\tests\streams.c"))) {
    & "$PSScriptRoot\compile-win32.ps1" -SourceFiles $application[1] -OutputFile "$OutputDirectory\$($application[0]).wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk -AddressBits $AddressBits
}
