param([Parameter(Mandatory)][string]$BuildDirectory, [Parameter(Mandatory)][string]$WasiSdkDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$sdk = Join-Path $build "win32\sdk"
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-sdk-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory "$root\input", "$root\output", "$root\application" | Out-Null
    [IO.File]::WriteAllText("$root\application\main.c", @'
#include <windows.h>
extern const char* message(void);
int main(void) {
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
    & "$source\scripts\compile-win32.ps1" -SourceFiles $sources -OutputFile "$root\user.wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk
    & "$build\wani.exe" run "$root\user.wasm" "$root\input" "$root\output"
    if ([IO.File]::ReadAllText("$root\output\sdk.bin") -cne 'SDK') { throw 'Build-output SDK output mismatch' }
    Remove-Item -LiteralPath "$root\output\sdk.bin"
    [IO.File]::WriteAllBytes("$root\input\input.bin", [byte[]](97,66,0,122,255))
    & "$build\wani.exe" run "$build\win32\uppercase.wasm" "$root\input" "$root\output"
    if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\output.bin")) -ne '4142005AFF') { throw 'Build-output Win32 example failed' }
    $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600)
    foreach ($argument in @('run', "$build\win32\commandline.wasm", "$root\input", "$root\output",
        '--env', "WANI_TEST_STARTUP=$unicode = value", '--env', 'WANI_TEST_EMPTY=',
        '--', '', 'two words', '--option', 'a"b\', $unicode)) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    $captured = [IO.MemoryStream]::new()
    try {
        $copy = $process.StandardOutput.BaseStream.CopyToAsync($captured)
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Build-output command-line application timed out' }
        $copy.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 37 -or [Convert]::ToHexString($captured.ToArray()) -ne '00FF4F0A' -or $errors.GetAwaiter().GetResult() -cne 'stderr') {
            throw 'Build-output arguments, streams, or exit code differ'
        }
    } finally { $captured.Dispose(); $process.Dispose() }
    [IO.File]::WriteAllText("$root\application\unsupported.c", '#include <windows.h>
int main(void) { return CreateEventW(0, FALSE, FALSE, 0) != 0; }')
    $before = (Get-FileHash -LiteralPath "$root\user.wasm").Hash
    $rejected = $false
    try {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$root\application\unsupported.c" -OutputFile "$root\user.wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk
    } catch {
        if ($_.Exception.Message -notmatch 'wasm-ld') { throw }
        $rejected = $true
    }
    if (!$rejected -or (Get-FileHash -LiteralPath "$root\user.wasm").Hash -ne $before) {
        throw 'Unresolved API was accepted or changed an existing module'
    }
    $rejected = $false
    try {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$root\application\message.c" -OutputFile "$root\user.wasm" -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory $sdk
    } catch {
        if ($_.Exception.Message -notmatch 'exactly one standard C main') { throw }
        $rejected = $true
    }
    if (!$rejected -or (Get-FileHash -LiteralPath "$root\user.wasm").Hash -ne $before) { throw 'Missing main was accepted or damaged output' }
    'Build-output SDK compilation and Win32 execution passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
