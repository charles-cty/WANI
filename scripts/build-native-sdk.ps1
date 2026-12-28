param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$WineDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
Get-Command wsl.exe -ErrorAction Stop | Out-Null
$source = Split-Path $PSScriptRoot -Parent
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$output = (Resolve-Path -LiteralPath $OutputDirectory).Path
$wine = (Resolve-Path -LiteralPath $WineDirectory).Path
function ConvertTo-WslPath([string]$Path) {
    if ($Path -match '^\\\\wsl(?:\.localhost|\$)\\[^\\]+(\\.*)$') {
        return $Matches[1].Replace('\', '/')
    }
    return (& wsl.exe --exec wslpath -a -u $Path).Trim()
}
$script = ConvertTo-WslPath "$source\scripts\build-native-sdk-wsl.sh"
& wsl.exe --exec bash $script (ConvertTo-WslPath $source) (ConvertTo-WslPath $output) (ConvertTo-WslPath $wine)
