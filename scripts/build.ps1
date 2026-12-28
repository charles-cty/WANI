param(
    [string]$BuildDirectory,
    [string]$WineDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [switch]$SkipTests,
    [string]$ClangExecutable = $env:WANI_CLANG,
    [string]$NativeSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
$source = Split-Path $PSScriptRoot -Parent
if ($source.StartsWith('\\')) { throw 'Copy the source to a Windows-local directory before building.' }
if (!$BuildDirectory) { $BuildDirectory = Join-Path $source 'build' }
if (!$WineDirectory) { $WineDirectory = Join-Path $source 'third_party\wine' }
foreach ($path in @($BuildDirectory, $WineDirectory, $WasiSdkDirectory)) {
    if (![IO.Path]::IsPathFullyQualified($path) -or $path.StartsWith('\\')) {
        throw 'Build and dependency paths must be absolute Windows-local paths.'
    }
}
if (!(Test-Path "$WasiSdkDirectory\bin\clang.exe")) { throw 'WASI SDK clang.exe not found.' }
if (!(Test-Path "$WineDirectory\.git")) { throw 'Initialize the pinned WINE submodule with git submodule update --init.' }
$expectedWine = (Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'sdk\wine-revision.txt') -Raw).Trim()
if ((git.exe -C $WineDirectory rev-parse HEAD) -ne $expectedWine) { throw 'Unexpected WINE revision.' }
if (git.exe -C $WineDirectory status --porcelain) { throw 'The WINE checkout must be unmodified. Use patches in the generated build tree.' }
Set-Location -LiteralPath $source
[Environment]::CurrentDirectory = $source
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$installation = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$installation) { throw 'Visual Studio with the x64 C++ tools is required.' }
& (Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64
Set-Location -LiteralPath $source
$configure = @('-S', $source, '-B', $BuildDirectory, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
    "-DWASI_SDK_DIR=$WasiSdkDirectory", "-DWANI_WINE_DIR=$WineDirectory", '-DBUILD_TESTING=ON')
if ($NativeSdkDirectory) {
    New-Item -ItemType Directory -Force -Path $NativeSdkDirectory | Out-Null
    $nativeSdk = (Resolve-Path -LiteralPath $NativeSdkDirectory).Path
    & "$PSScriptRoot\build-native-sdk.ps1" -OutputDirectory $nativeSdk -WineDirectory $WineDirectory
    $configure += "-DWANI_NATIVE_SDK=$nativeSdk"
}
if ($ClangExecutable) { $configure += "-DWANI_CLANG_EXECUTABLE=$ClangExecutable" }
cmake.exe @configure
cmake.exe --build $BuildDirectory -j 4
if (!$SkipTests) { ctest.exe --test-dir $BuildDirectory --output-on-failure }
