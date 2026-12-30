# SPDX-License-Identifier: Apache-2.0
# Non-invasive x64 PE NTAPI I/O differential testing launcher (1A + 2B + 3A/3-II + 4A + 5A).
param(
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [string[]]$Arguments = @(),
    [string]$InputDirectory,
    [string]$StandardInputPath,
    [string[]]$Environment = @(),
    [string[]]$IgnoreNtapi = @(),
    [ValidateRange(1, 20)][int]$Repeats = 2,
    [ValidateRange(1, 3600)][int]$TimeoutSeconds = 30,
    [ValidateRange(1, 64)][int]$MaxPerShard = 24,
    [ValidateRange(0, 50)][int]$MaxRepro = 10,
    [switch]$NoReproVerify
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

$Build = Get-LocalPath $Build
$Executable = Get-LocalPath $Executable
$Output = Get-LocalPath $Output
$tool = Get-LocalPath $PSScriptRoot

if (!$NoReproVerify) {
    $vswhere = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $installation = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($installation) {
            & (Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64
        }
    }
}

$cliArgs = @(
    'run',
    '--build', $Build,
    '--executable', $Executable,
    '--output', $Output,
    '--repeats', $Repeats,
    '--timeout', $TimeoutSeconds,
    '--max-per-shard', $MaxPerShard,
    '--max-repro', $MaxRepro
)
if ($InputDirectory) { $cliArgs += '--input', (Get-LocalPath $InputDirectory) }
if ($StandardInputPath) { $cliArgs += '--stdin', (Get-LocalPath $StandardInputPath) }
foreach ($entry in $Environment) { $cliArgs += '--env', $entry }
foreach ($api in $IgnoreNtapi) { $cliArgs += '--ignore-ntapi', $api }
if ($NoReproVerify) { $cliArgs += '--no-repro-verify' }
if ($Arguments.Count -gt 0) { $cliArgs += '--'; $cliArgs += $Arguments }

$PSNativeCommandUseErrorActionPreference = $false
& uv.exe run --no-project --python 'cpython>=3.12' python (Join-Path $tool 'diff_pe.py') @cliArgs
exit $LASTEXITCODE
