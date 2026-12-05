# SPDX-License-Identifier: Apache-2.0
param(
    [Parameter(Mandatory)][ValidateSet(32, 64)][int]$AddressBits,
    [Parameter(Mandatory)][string]$WasiSdk,
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$Case,
    [Parameter(Mandatory)][string]$Output,
    [ValidateRange(2, 30)][int]$Repeats = 3,
    [ValidateRange(1, 3600)][int]$TimeoutSeconds = 30
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Use x64 Windows and PowerShell 7.4 or later.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run in an elevated session to enable the DTrace syscall provider.'
}

function Get-LocalPath([string]$Path) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($full.StartsWith('\\')) { throw "Use a Windows-local path: $Path" }
    return $full
}

$WasiSdk = Get-LocalPath $WasiSdk
$Build = Get-LocalPath $Build
$Case = Get-LocalPath $Case
$Output = Get-LocalPath $Output
$tool = Get-LocalPath $PSScriptRoot
$vswhere = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$options = '-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath'
$installation = & $vswhere @options
if (!$installation) { throw 'Visual Studio with the x86 and x64 C++ tools is required.' }
$architecture = if ($AddressBits -eq 32) { 'x86' } else { 'amd64' }
& (Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1') -Arch $architecture -HostArch amd64
Set-Location -LiteralPath $tool
[Environment]::CurrentDirectory = $tool

$arguments = @('--bits', $AddressBits, '--wasi-sdk', $WasiSdk, '--build', $Build, '--case', $Case,
    '--output', $Output, '--repeats', $Repeats, '--timeout', $TimeoutSeconds)
$PSNativeCommandUseErrorActionPreference = $false
& uv.exe run --no-project --python 'cpython>=3.12' python (Join-Path $tool 'run.py') @arguments
exit $LASTEXITCODE
