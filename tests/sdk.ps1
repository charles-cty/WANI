param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [ValidateSet(32, 64)][int]$AddressBits = 32,
    [string]$ZigExecutable
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$compile = "$source\scripts\compile-win32.ps1"
$guestBuild = "$build\win$AddressBits"
$catalog = Get-Content -LiteralPath "$guestBuild\sdk\pe-exports.json" -Raw | ConvertFrom-Json -AsHashtable
$active = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($entry in $catalog.exports) {
    if ($entry.behavior -notin 'local', 'sdk') { continue }
    foreach ($binding in $entry.bindings) {
        if ($binding.library -eq 'ntdll.dll' -and $AddressBits -in $binding.architectures) {
            $null = $active.Add($binding.name)
        }
    }
}
$traced = Get-Content -LiteralPath "$PSScriptRoot\nt-workload-20261217.txt"
$missing = @($traced | Where-Object { !$active.Contains($_) })
if ($missing.Count) { throw "Missing NT bindings for PE$AddressBits ($($missing -join ', '))" }
$compileOptions = @{ WasiSdkDirectory = $WasiSdkDirectory; SdkDirectory = "$guestBuild\sdk"; AddressBits = $AddressBits }
if ($ZigExecutable) { $compileOptions.ZigExecutable = $ZigExecutable }
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-sdk-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory "$root\input", "$root\output", "$root\application" | Out-Null
    [IO.File]::WriteAllText("$root\application\main.c", @'
#include <windows.h>
#include <wani-sdk.h>
extern const char* message(void);
int main(int argc, char** argv) {
    if (argc != 2 || argv[1][0] != 'x' || argv[1][1]) return 3;
    SetLastError(0xfedcba98u);
    if (wani_initialize_guest() != (uint32_t)argc || wani_guest_arguments() != argv ||
        GetLastError() != 0xfedcba98u) return 4;
    HANDLE file = CreateFileW(L"output\\sdk.bin", GENERIC_WRITE, FILE_SHARE_READ,
        0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return 1;
    DWORD count = 0;
    BOOL success = WriteFile(file, message(), 3, &count, 0);
    BOOL closed = CloseHandle(file);
    return success && closed && count == 3 ? 0 : 2;
}
'@)
    [IO.File]::WriteAllText("$root\application\message.c", 'const char* message(void) { return "SDK"; }')
    $sources = @("$root\application\main.c", "$root\application\message.c")
    & $compile -SourceFiles $sources -OutputFile "$root\user.wasm" @compileOptions
    & "$build\wani.exe" run "$root\user.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' -- x
    if ([IO.File]::ReadAllText("$root\output\sdk.bin") -cne 'SDK') { throw 'Build-output SDK output mismatch' }
    & $compile -SourceFiles "$source\tests\sdk-entry.c" -OutputFile "$root\custom.wasm" -EntryPoint wani_main @compileOptions
    & "$build\wani.exe" run "$root\custom.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\'
    Remove-Item -LiteralPath "$root\output\sdk.bin"
    [IO.File]::WriteAllBytes("$root\input\input.bin", [byte[]](97,66,0,122,255))
    $uppercaseSource = "$source\examples\win32\uppercase.c"
    & $compile -SourceFiles $uppercaseSource -OutputFile "$root\uppercase.wasm" @compileOptions
    & "$build\wani.exe" run "$root\uppercase.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\'
    if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\output.bin")) -ne '4142005AFF') { throw 'Build-output Win32 example failed' }
    $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600)
    foreach ($argument in @('run', "$guestBuild\commandline.wasm", '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\',
        '--env', "WANI_TEST_STARTUP=$unicode = value", '--env', 'WANI_TEST_EMPTY=',
        '--', '', 'two words', '--option', 'a"b\', $unicode)) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    $captured = [IO.MemoryStream]::new()
    try {
        $copy = $process.StandardOutput.BaseStream.CopyToAsync($captured)
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Build-output command-line application timed out' }
        $null = $copy.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 37 -or [Convert]::ToHexString($captured.ToArray()) -ne '00FF4F0A' -or $errors.GetAwaiter().GetResult() -cne 'stderr') {
            throw "Guest exit $($process.ExitCode), stdout $([Convert]::ToHexString($captured.ToArray())), stderr $($errors.GetAwaiter().GetResult())"
        }
    } finally { $captured.Dispose(); $process.Dispose() }
    [IO.File]::WriteAllText("$root\application\unsupported.c", @'
extern int wani_test_missing_symbol(void);
int main(void) { return wani_test_missing_symbol(); }
'@)
    $before = (Get-FileHash -LiteralPath "$root\user.wasm").Hash
    $rejected = $false
    try {
        & $compile -SourceFiles "$root\application\unsupported.c" -OutputFile "$root\user.wasm" @compileOptions 2> "$root\link-errors.txt"
    } catch {
        $diagnostic = Get-Content -LiteralPath "$root\link-errors.txt" -Raw
        if ($diagnostic -notmatch 'undefined symbol:') { throw }
        $rejected = $true
    }
    if (!$rejected -or (Get-FileHash -LiteralPath "$root\user.wasm").Hash -ne $before) {
        throw 'Unresolved API was accepted or changed an existing module'
    }
    $invalidEntries = @(
        @{ Sources = @("$root\application\message.c"); Description = 'Missing main' },
        @{ Sources = @($sources[0], $uppercaseSource); Description = 'Multiple main functions' }
    )
    foreach ($case in $invalidEntries) {
        $rejected = $false
        try {
            & $compile -SourceFiles $case.Sources -OutputFile "$root\user.wasm" @compileOptions
        } catch {
            if ($_.Exception.Message -notmatch 'exactly one standard C main') { throw }
            $rejected = $true
        }
        if (!$rejected -or (Get-FileHash -LiteralPath "$root\user.wasm").Hash -ne $before) {
            throw "$($case.Description) was accepted or damaged output"
        }
    }
    & $compile -SourceFiles "$source\tests\sdk-thread.c" -OutputFile "$root\thread.wasm" @compileOptions
    & $compile -SourceFiles "$source\tests\sdk-devices.c" -OutputFile "$root\devices.wasm" @compileOptions
    & "$build\wani.exe" run "$root\devices.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount '\Device\HarddiskVolume3' "$root\output" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\sdk-async.c" -OutputFile "$root\async.wasm" @compileOptions
    & "$build\wani.exe" run "$root\async.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\api-coverage.c" -OutputFile "$root\coverage.wasm" @compileOptions
    & "$build\wani.exe" run "$root\coverage.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\pe-messages.c" -OutputFile "$root\pe-messages.wasm" @compileOptions
    & "$build\wani.exe" run "$root\pe-messages.wasm" --mount-ro 'C:\' "$root" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\pe-auto.c" -OutputFile "$root\pe-auto.wasm" @compileOptions
    & "$build\wani.exe" run "$root\pe-auto.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\pe-format.c" -OutputFile "$root\pe-format.wasm" @compileOptions
    & "$build\wani.exe" run "$root\pe-format.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --cwd 'C:\' --handles 128
    & $compile -SourceFiles "$source\tests\pe-scan.c" -OutputFile "$root\pe-scan.wasm" @compileOptions
    & "$build\wani.exe" run "$root\pe-scan.wasm" --mount-ro 'C:\' "$root" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\pe-buffer.c" -OutputFile "$root\pe-buffer.wasm" @compileOptions
    & "$build\wani.exe" run "$root\pe-buffer.wasm" --mount-ro 'C:\' "$root" --cwd 'C:\'
    & $compile -SourceFiles "$source\tests\debug-events.c" -OutputFile "$root\debug-events.wasm" @compileOptions
    & "$build\wani.exe" run "$root\debug-events.wasm" --mount-ro 'C:\' "$root" --cwd 'C:\'
    & "$build\wani.exe" run "$root\thread.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\'
    $records = [IO.File]::ReadAllText("$root\output\threads.bin")
    if ($records.Length -ne 1152 -or [regex]::Matches($records, 'M').Count -ne 576 -or
        [regex]::Matches($records, 'C').Count -ne 576) {
        throw 'Concurrent writes through duplicated file handles lost records'
    }
    & {
        $PSNativeCommandUseErrorActionPreference = $false
        & "$build\wani.exe" run "$root\thread.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --timeout-ms 5000 -- main
        if ($LASTEXITCODE -ne 71) { throw 'ExitProcess on the main thread failed' }
        & "$build\wani.exe" run "$root\thread.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --timeout-ms 5000 -- child
        if ($LASTEXITCODE -ne 73) { throw 'ExitProcess on a secondary thread failed' }
        foreach ($mode in 'prepare-main','prepare-child','prepare-race') {
            & "$build\wani.exe" run "$root\thread.wasm" --memory-mib 64 --gas 1000000000 --timeout-ms 10000 -- $mode
            if ($LASTEXITCODE -ne 79) { throw "Process exit preparation failed: $mode" }
        }
        foreach ($mode in 'primary-return','primary-exit') {
            & "$build\wani.exe" run "$root\thread.wasm" --memory-mib 64 --gas 1000000000 --timeout-ms 10000 -- $mode
            $expected = if ($mode -eq 'primary-return') { 81 } else { 83 }
            if ($LASTEXITCODE -ne $expected) { throw "Primary thread exit failed: $mode" }
        }
    }
    $mapped = [byte[]]::new(65539)
    $mapped[0] = 37
    $mapped[65535] = 71
    $mapped[65536] = 113
    $mapped[65538] = 157
    [IO.File]::WriteAllBytes("$root\input\mapped.bin", $mapped)
    $memoryTest = if ($AddressBits -eq 32) { 'standard-memory.c' } else { 'sdk-mapping.c' }
    & $compile -SourceFiles "$source\tests\$memoryTest" -OutputFile "$root\mapping.wasm" @compileOptions
    & "$build\wani.exe" run "$root\mapping.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\'
    if ($AddressBits -eq 32) {
        & $compile -SourceFiles "$source\tests\sdk-mapping.c" -OutputFile "$root\file-mapping.wasm" @compileOptions
        & "$build\wani.exe" run "$root\file-mapping.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\'
    }
    $mappingImage = if ($AddressBits -eq 32) { "$root\file-mapping.wasm" } else { "$root\mapping.wasm" }
    $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
    $start.UseShellExecute = $false
    $start.RedirectStandardError = $true
    foreach ($argument in @('run', $mappingImage, '--mount-ro', 'C:\', $root, '--cwd', 'C:\', '--', 'readonly-write')) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $diagnostic = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Read-only mapped write timed out.' }
        $message = $diagnostic.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 1 -or $message -notmatch 'wasm trap:') {
            throw "Read-only mapped write did not produce a guest trap: $message"
        }
    } finally { $process.Dispose() }
    if ($AddressBits -eq 32) {
        & "$build\wani.exe" run "$root\mapping.wasm" --mount-ro 'C:\' "$root" --cwd 'C:\' --memory-mib 8 -- quota
    }
    & $compile -SourceFiles "$source\tests\sdk-heap.c" -OutputFile "$root\heap.wasm" @compileOptions
    & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --memory-mib 64 --gas 10000000000
    if ($AddressBits -eq 64) {
        & "$build\wani.exe" run "$root\mapping.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --handles 2 -- quota
        & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --memory-mib 8 -- quota
        & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --memory-mib 8 -- exact
        & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --memory-mib 8 -- private
        & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --memory-mib 64 --gas 10000000000 -- xpressure
        foreach ($budget in @(8, 32, 64, 128)) {
            & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --memory-mib $budget --gas 10000000000 -- reuse
        }
    }
    if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\input\mapped.bin")) -ne [Convert]::ToHexString($mapped)) {
        throw 'Read-only mapped input changed'
    }
    'Build-output SDK compilation and Win32 execution passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
