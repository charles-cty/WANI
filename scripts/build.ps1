param(
    [string]$BuildDirectory,
    [string]$EngineDirectory,
    [string]$WineDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [switch]$SkipTests
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
$source = Split-Path $PSScriptRoot -Parent
if ($source.StartsWith('\\')) { throw 'Copy the source to a Windows-local directory before building.' }
if (!$BuildDirectory) { $BuildDirectory = Join-Path $source 'build' }
if (!$EngineDirectory) { $EngineDirectory = Join-Path $source '_deps\wasm3' }
if (!$WineDirectory) { $WineDirectory = Join-Path $source 'third_party\wine' }
foreach ($path in @($BuildDirectory, $EngineDirectory, $WineDirectory, $WasiSdkDirectory)) {
    if (![IO.Path]::IsPathFullyQualified($path) -or $path.StartsWith('\\')) {
        throw 'Build and dependency paths must be absolute Windows-local paths.'
    }
}
if (!(Test-Path "$WasiSdkDirectory\bin\clang.exe")) { throw 'WASI SDK clang.exe not found.' }
if (!(Test-Path "$WineDirectory\.git")) { throw 'Initialize the pinned WINE submodule with git submodule update --init.' }
if ((git.exe -C $WineDirectory rev-parse HEAD) -ne '7384c8babcaa411a0014bf223068a633d7bfa899') { throw 'Unexpected WINE revision.' }
if (git.exe -C $WineDirectory status --porcelain) { throw 'The WINE checkout must be unmodified. Use patches in the generated build tree.' }
$revision = '28ecb9af6d2040e474a70f7cb7f43666740141fb'
if (!(Test-Path $EngineDirectory)) {
    New-Item -ItemType Directory -Force (Split-Path $EngineDirectory -Parent) | Out-Null
    git.exe clone --no-checkout https://github.com/wasm3/wasm3.git $EngineDirectory
    git.exe -C $EngineDirectory checkout --detach $revision
}
if ((git.exe -C $EngineDirectory rev-parse HEAD) -ne $revision) { throw 'Unexpected wasm3 revision.' }
if (git.exe -C $EngineDirectory status --porcelain) { throw 'The wasm3 checkout must be unmodified.' }
Set-Location -LiteralPath $source
[Environment]::CurrentDirectory = $source
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$installation = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$installation) { throw 'Visual Studio with the x64 C++ tools is required.' }
& (Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64
Set-Location -LiteralPath $source
$configure = @('-S', $source, '-B', $BuildDirectory, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
    "-DWASM3_SOURCE_DIR=$EngineDirectory", "-DWASI_SDK_DIR=$WasiSdkDirectory", "-DWANI_WINE_DIR=$WineDirectory", '-DBUILD_TESTING=ON')
cmake.exe @configure
cmake.exe --build $BuildDirectory -j 4
if (!$SkipTests) { ctest.exe --test-dir $BuildDirectory --output-on-failure }
