param([Parameter(Mandatory)][string]$BuildDirectory, [string[]]$Backends = @())
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$Backends = @($Backends | ForEach-Object { $_.Split(',') })
$PSNativeCommandUseErrorActionPreference = $true
. "$PSScriptRoot\backends.ps1"
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$targets = if ($Backends.Count) { $Backends } else { Get-WaniTestBackends $build }
foreach ($width in $targets) {
    $modes = @('handlers', 'signal', 'default', 'blocked', 'break', 'break-signal', 'mutations')
    if ($width -in @('wasm32', 'wasm64')) { $modes += @('pe32', 'pe64', 'pe-signal32', 'pe-signal64', 'exhausted', 'fuel') }
    foreach ($mode in $modes) {
        "CONTROL`t$width`t$mode"
        if ($width -eq 'windows-reference') {
            & "$build\win32\console-native.exe" --events "$build\win32\control-events-native.exe" - $mode
        } elseif ($width -eq 'wani-native') {
            & "$build\win32\console-native.exe" --native-events "$build\wani.exe" "$build\control-events-wani.exe" $mode
        } elseif ($width -eq 'wani-native-pe') {
            & "$build\win32\console-native.exe" --native-pe-events "$build\wani.exe" "$build\control-events-pe.exe" $mode
        } else {
            & "$build\win32\console-native.exe" --events "$build\wani.exe" "$build\win$($width.Substring(4))\control-events.wasm" $mode
        }
    }
}
'Console event integration passed.'
