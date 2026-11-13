param(
    [string]$WorkRoot = (Join-Path $env:TEMP 'wani-feasibility'),
    [string]$SourceRoot = (Split-Path $PSScriptRoot -Parent),
    [string]$WasiSdk = (Join-Path $WorkRoot 'wasi-sdk-34.0-x86_64-windows'),
    [switch]$Wine
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true

if ($SourceRoot.StartsWith('\\') -or $WorkRoot.StartsWith('\\')) {
    throw 'Copy the source to a Windows-local directory before running this script.'
}
New-Item -ItemType Directory -Force $WorkRoot | Out-Null
$clang = Join-Path $WasiSdk 'bin\clang.exe'
Set-Location -LiteralPath $WorkRoot
[Environment]::CurrentDirectory = $WorkRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$installation = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$installation) { throw 'MSVC x64 toolchain not found.' }
& (Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64
Set-Location -LiteralPath $WorkRoot
Get-Command cl.exe, link.exe, dumpbin.exe | ForEach-Object { "TOOL $($_.Source)" }
$lld = Join-Path $WasiSdk 'bin\wasm-ld.exe'
if (!(Test-Path $clang) -or !(Test-Path $lld)) { throw 'Set WasiSdk to a Windows WASI SDK installation.' }

$engineRevision = '28ecb9af6d2040e474a70f7cb7f43666740141fb'
if (!(Test-Path 'wasm3')) {
    git.exe clone --no-checkout https://github.com/wasm3/wasm3.git wasm3
    git.exe -C wasm3 checkout --detach $engineRevision
}
if ((git.exe -C wasm3 rev-parse HEAD) -ne $engineRevision) {
    throw 'The wasm3 checkout does not match the pinned revision.'
}
if (git.exe -C wasm3 status --porcelain) { throw 'The wasm3 checkout must be unmodified.' }

$output = Join-Path $WorkRoot 'out'
New-Item -ItemType Directory -Force $output | Out-Null
lib.exe /nologo /machine:x64 "/def:$SourceRoot\experiments\nt-worker\ntdll_crt.def" "/out:$output\ntdll_crt.lib"
$guestSource = Join-Path $SourceRoot 'experiments\nt-worker\guest.c'
& $clang --target=wasm32 -O2 -ffreestanding -nostdlib -c $guestSource -o "$output\guest.o"
& $lld --no-entry --export=run_tests --export=read_byte --export=grow_memory --export=spin --initial-memory=131072 --max-memory=131072 "$output\guest.o" -o "$output\guest.wasm"
$bytes = [IO.File]::ReadAllBytes("$output\guest.wasm")
$header = 'static const unsigned char guest_bytes[] = {' + ($bytes -join ',') + '};'
[IO.File]::WriteAllText("$output\guest_bytes.h", $header)
$wineSource = ''
if ($Wine) {
    $wineDirectory = Join-Path $WorkRoot 'wine-component'
    & "$SourceRoot\experiments\wine-integer\prepare.ps1" -OutputDirectory $output -WineDirectory $wineDirectory
    $wineSource = Join-Path $wineDirectory 'large_int.c'
    $include = Join-Path $SourceRoot 'experiments\wine-integer\include'
    $wineTest = Join-Path $SourceRoot 'experiments\wine-integer\cases.c'
    $memorySource = Join-Path $SourceRoot 'experiments\wine-integer\memory.c'
    foreach ($unit in @(@($wineSource, 'wine'), @($wineTest, 'cases'), @($memorySource, 'memory'))) {
        & $clang --target=wasm32 -O2 -ffreestanding -nostdlib -I $include -I $output -c $unit[0] -o "$output\$($unit[1]).o"
    }
    & $lld --no-entry --export=run_tests --initial-memory=262144 --max-memory=262144 "$output\wine.o" "$output\cases.o" "$output\memory.o" -o "$output\wine.wasm"
    $bytes = [IO.File]::ReadAllBytes("$output\wine.wasm")
    $header = 'static const unsigned char wine_bytes[] = {' + ($bytes -join ',') + '};'
    [IO.File]::WriteAllText("$output\wine_bytes.h", $header)
}

$build = Join-Path $WorkRoot 'build'
cmake.exe -S "$SourceRoot\experiments\nt-worker" -B $build -G Ninja -DCMAKE_BUILD_TYPE=Release "-DWASM3_SOURCE_DIR=$WorkRoot\wasm3" "-DGUEST_HEADER_DIR=$output" "-DWINE_SOURCE_FILE=$wineSource"
cmake.exe --build $build -j 4
dumpbin.exe /imports "$build\nt_worker.exe" | Out-File "$output\imports.txt"
$imports = Get-Content "$output\imports.txt" -Raw
$libraries = @([regex]::Matches($imports, '(?im)^\s+([\w.-]+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
if ($libraries.Count -ne 1 -or $libraries[0] -ne 'ntdll.dll') {
    throw "Unexpected worker dependencies: $libraries"
}
$map = Get-Content "$build\nt_worker.map" -Raw
if ($map -match '\b(fopen|fclose|fread|fseek|ftell|remove|rename|strtoll|strtoull|_errno|isspace)\b') {
    throw 'An unavailable host helper survived link-time elimination.'
}
ctest.exe --test-dir $build --output-on-failure --output-junit "$output\tests.xml"
