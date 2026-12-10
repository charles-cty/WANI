param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
foreach ($width in @('native', '32', '64')) {
    $modes = @('handlers', 'signal', 'default', 'blocked', 'break', 'break-signal', 'mutations')
    if ($width -ne 'native') { $modes += @('pe32', 'pe64', 'pe-signal32', 'pe-signal64', 'exhausted', 'fuel') }
    foreach ($mode in $modes) {
        "CONTROL`t$width`t$mode"
        if ($width -eq 'native') {
            & "$build\win32\console-native.exe" --events "$build\win32\control-events-native.exe" - $mode
        } else {
            & "$build\win32\console-native.exe" --events "$build\wani.exe" "$build\win$width\control-events.wasm" $mode
        }
    }
}
'Console event integration passed.'
