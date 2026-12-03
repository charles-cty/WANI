param(
    [Parameter(Mandatory)][string[]]$SourceFiles,
    [Parameter(Mandatory)][string]$OutputFile,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [string]$SdkDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build\win32\sdk'),
    [string]$ZigExecutable
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
$SdkDirectory = (Resolve-Path -LiteralPath $SdkDirectory).Path
$WasiSdkDirectory = (Resolve-Path -LiteralPath $WasiSdkDirectory).Path
$OutputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
if ($OutputFile.StartsWith('\\') -or $SdkDirectory.StartsWith('\\') -or $WasiSdkDirectory.StartsWith('\\')) {
    throw 'Use Windows-local source, SDK, and output paths.'
}
$compiler = "$WasiSdkDirectory\bin\clang.exe"
$targetFlags = @('--target=wasm32-wasip1', "--sysroot=$WasiSdkDirectory\share\wasi-sysroot")
$linker = "$WasiSdkDirectory\bin\wasm-ld.exe"
$linkFlags = @('--no-entry', '--export=wani_main')
if ($ZigExecutable) {
    $zig = (Get-Command -Name $ZigExecutable -CommandType Application -ErrorAction Stop).Path
    if ($zig.StartsWith('\\')) { throw 'Use a Windows-local Zig executable.' }
    $compiler = $zig
    $targetFlags = @('cc', '-target', 'wasm32-wasi', '-lc')
    $linker = $zig
    # Match the wasm-ld stack size so small modules fit under the default memory limit.
    $linkFlags = @('cc', '-target', 'wasm32-wasi', '-nostdlib', '-Wl,--no-entry',
        '-Wl,--export=wani_main', '-Wl,-z,stack-size=65536')
}
$compileFlags = $targetFlags + @('-O2', '-fno-builtin', '-fshort-wchar', '-D_WIN32', '-DWIN32_LEAN_AND_MEAN',
    "-I$SdkDirectory\include")
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('wani-compile-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $temporary | Out-Null
try {
    $objects = @()
    $entries = 0
    foreach ($source in $SourceFiles) {
        $source = (Resolve-Path -LiteralPath $source).Path
        if ($source.StartsWith('\\')) { throw 'Use Windows-local source paths.' }
        if ([IO.Path]::GetExtension($source) -ne '.c') { throw 'The guest compiler currently accepts C source files.' }
        $object = Join-Path $temporary ("application-$($objects.Count).o")
        & $compiler @compileFlags -c $source -o $object
        $symbols = & "$WasiSdkDirectory\bin\llvm-nm.exe" --defined-only --format=posix $object
        $entries += @($symbols | Where-Object { $_ -match '^__main_(argc_argv|void) ' }).Count
        $objects += $object
    }
    if ($entries -ne 1) { throw 'Supply exactly one standard C main function.' }
    # Unresolved functions are link errors. Only explicit wani_v2 imports survive.
    & $linker @linkFlags @objects "$SdkDirectory\lib\wani-win32.a" -o "$temporary\application.wasm"
    Move-Item -LiteralPath "$temporary\application.wasm" -Destination $OutputFile -Force
} finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
