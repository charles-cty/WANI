param(
    [Parameter(Mandatory)][string[]]$SourceFiles,
    [Parameter(Mandatory)][string]$OutputFile,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [string]$SdkDirectory,
    [ValidateSet(32, 64)][int]$AddressBits = 32,
    [ValidateSet('main', 'wani_main')][string]$EntryPoint = 'main',
    [string]$ZigExecutable,
    [string]$ClangExecutable = $env:WANI_CLANG
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
if (!$SdkDirectory) {
    $SdkDirectory = Join-Path (Split-Path $PSScriptRoot -Parent) "build\win$AddressBits\sdk"
}
$SdkDirectory = (Resolve-Path -LiteralPath $SdkDirectory).Path
$WasiSdkDirectory = (Resolve-Path -LiteralPath $WasiSdkDirectory).Path
$OutputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
if ($OutputFile.StartsWith('\\') -or $SdkDirectory.StartsWith('\\') -or $WasiSdkDirectory.StartsWith('\\')) {
    throw 'Use Windows-local source, SDK, and output paths.'
}
$compiler = "$WasiSdkDirectory\bin\clang.exe"
$targetFlags = @("--target=wasm$AddressBits-wasip1", '-nostdlibinc')
$abiFile = Join-Path $SdkDirectory 'c-abi.txt'
$cAbi = (Get-Content -LiteralPath $abiFile -Raw).Trim()
if ($cAbi -notin @('wasm', 'llp64')) { throw 'The SDK has an unknown C ABI.' }
if ($cAbi -eq 'llp64') {
    if ($AddressBits -ne 64) { throw 'The LLP64 SDK requires 64-bit addresses.' }
    if (!$ClangExecutable -or $ZigExecutable) { throw 'This SDK requires the WANI LLP64 Clang compiler. Set WANI_CLANG.' }
    $compiler = (Get-Command $ClangExecutable -CommandType Application -ErrorAction Stop).Source
    $targetFlags += @('-Xclang', '-target-abi', '-Xclang', 'llp64')
    $macros = & $compiler @targetFlags -dM -E -x c NUL
    if ($macros -notcontains '#define __WANI_LLP64__ 1') { throw 'The compiler does not implement the WANI LLP64 ABI.' }
}
$linker = "$WasiSdkDirectory\bin\wasm-ld.exe"
# wasm32 uses standard linear memory; wasm64 includes an inaccessible low page.
$maximumMemory = if ($AddressBits -eq 32) { 268435456 } else { 268500992 }
$linkFlags = @('-m', "wasm$AddressBits", '--no-entry', '--export=wani_main', '--export-memory',
    '--export=__wasm_call_ctors',
    '--shared-memory', '--import-memory=wani_v6,memory', '--export-table', '--table-base=2', "--max-memory=$maximumMemory",
    '--export-if-defined=wani_thread_start', '--export=__stack_pointer',
    '--export=__wasm_init_tls', '--export=__tls_size', '--export=__tls_align',
    '--global-base=65536', '--no-stack-first', '-z', 'stack-size=65536')
if ($ZigExecutable) {
    $zig = (Get-Command -Name $ZigExecutable -CommandType Application -ErrorAction Stop | Select-Object -First 1).Path
    if ($zig.StartsWith('\\')) { throw 'Use a Windows-local Zig executable.' }
    $compiler = $zig
    $targetFlags = @('cc', '-target', "wasm$AddressBits-wasi", '-nostdlibinc')
}
if ($AddressBits -eq 64) {
    $targetFlags += '-D_WIN64'
}
$compileFlags = $targetFlags + @('-O2', '-matomics', '-mbulk-memory', '-fno-builtin', '-fshort-wchar', '-D_WIN32', '-DWIN32_LEAN_AND_MEAN',
    "-I$SdkDirectory\include\msvcrt", "-I$SdkDirectory\include")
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
        $entryPattern = if ($EntryPoint -eq 'main') { '^__main_(argc_argv|void) ' } else { '^wani_main ' }
        $entries += @($symbols | Where-Object { $_ -match $entryPattern }).Count
        $objects += $object
    }
    if ($entries -ne 1) {
        if ($EntryPoint -eq 'main') { throw 'Supply exactly one standard C main function.' }
        throw 'Supply exactly one custom wani_main function.'
    }
    # Unresolved functions are link errors. Only explicit wani_v6 imports survive.
    & $linker @linkFlags @objects "$SdkDirectory\lib\wani-win32.a" -o "$temporary\application.wasm"
    Move-Item -LiteralPath "$temporary\application.wasm" -Destination $OutputFile -Force
} finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
