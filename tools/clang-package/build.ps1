param(
    [Parameter(Mandatory)][string]$LlvmSource,
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$InstallDirectory,
    [int]$Jobs = 4
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
$source = (Resolve-Path -LiteralPath $LlvmSource).Path
if ($source.StartsWith('\\') -or $BuildDirectory.StartsWith('\\') -or $InstallDirectory.StartsWith('\\')) {
    throw 'Use Windows-local LLVM source, build and install directories.'
}
Set-Location -LiteralPath $source
[Environment]::CurrentDirectory = $source
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$installation = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& (Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 | Out-Null
Set-Location -LiteralPath $source
[Environment]::CurrentDirectory = $source
& git.exe apply --check "$PSScriptRoot\llp64.patch"
& git.exe apply "$PSScriptRoot\llp64.patch"
$env:CL = '/utf-8'
$configure = @('-S', "$source\llvm", '-B', $BuildDirectory, '-G', 'Ninja',
    '-DCMAKE_BUILD_TYPE=Release', '-DLLVM_ENABLE_PROJECTS=clang', '-DLLVM_TARGETS_TO_BUILD=WebAssembly',
    '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_BENCHMARKS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF',
    '-DCLANG_INCLUDE_TESTS=OFF', '-DCLANG_ENABLE_STATIC_ANALYZER=OFF', '-DCLANG_ENABLE_ARCMT=OFF',
    '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
    "-DCMAKE_INSTALL_PREFIX=$InstallDirectory")
& cmake.exe @configure
& cmake.exe --build $BuildDirectory --target clang clang-resource-headers -j $Jobs
& cmake.exe --install $BuildDirectory --component clang
& cmake.exe --install $BuildDirectory --component clang-resource-headers
