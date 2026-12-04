param(
    [Parameter(Mandatory)][string]$WineDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
Get-Command widl.exe -ErrorAction Stop | Out-Null
if ((git.exe -C $WineDirectory rev-parse HEAD) -ne '7384c8babcaa411a0014bf223068a633d7bfa899') {
    throw 'Unexpected WINE revision.'
}
if (git.exe -C $WineDirectory status --porcelain) {
    throw 'The WINE checkout must be unmodified.'
}
New-Item -ItemType Directory -Force "$OutputDirectory\dlls\kernelbase", "$OutputDirectory\dlls\bcryptprimitives" | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
foreach ($name in 'file.c', 'volume.c', 'memory.c', 'process.c', 'sync.c', 'kernelbase.h') {
    Copy-Item -LiteralPath "$WineDirectory\dlls\kernelbase\$name" -Destination "$OutputDirectory\dlls\kernelbase" -Force
}
Copy-Item -LiteralPath "$WineDirectory\dlls\bcryptprimitives\main.c" -Destination "$OutputDirectory\dlls\bcryptprimitives" -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory 'include') -Destination $OutputDirectory -Recurse -Force
$patchDirectory = Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine'
foreach ($patch in Get-ChildItem -LiteralPath $patchDirectory -Filter '*.patch' -File | Sort-Object Name) {
    # Keep Git from discovering a parent checkout and filtering patch paths.
    $apply = @('-C', $OutputDirectory, "--git-dir=$OutputDirectory\.git", 'apply', '--no-index', $patch.FullName)
    git.exe @apply
}
# Generate the COM type headers included by the complete WINE translation unit.
foreach ($name in @('wtypesbase', 'wtypes', 'unknwn', 'objidlbase', 'objidl', 'shtypes', 'propidl', 'oaidl')) {
    widl.exe --win32 --nostdinc -I "$OutputDirectory\include" -h -o "$OutputDirectory\include\$name.h" "$OutputDirectory\include\$name.idl"
}
