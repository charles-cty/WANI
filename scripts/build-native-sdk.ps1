param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$WineDirectory,
    [string]$LlvmDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$source = Split-Path $PSScriptRoot -Parent
if (!$LlvmDirectory) {
    $LlvmDirectory = Split-Path (Get-Command llvm-link.exe -CommandType Application -ErrorAction Stop).Source -Parent
}
& "$PSScriptRoot\prepare-wine.ps1" -WineDirectory $WineDirectory -OutputDirectory "$OutputDirectory\generated" -Win64
& uv.exe run --no-project python "$source\sdk\embed-nls.py" "$WineDirectory\nls" "$OutputDirectory\generated\wani-nls-data.h"
& uv.exe run --no-project python "$source\sdk\build-native.py" --output $OutputDirectory --llvm-bin $LlvmDirectory --wine $WineDirectory
