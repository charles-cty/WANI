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
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\kernelbase\file.c") -Destination (Join-Path $OutputDirectory "wine-file.c") -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\kernelbase\volume.c") -Destination (Join-Path $OutputDirectory "wine-volume.c") -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\kernelbase\memory.c") -Destination (Join-Path $OutputDirectory "wine-memory.c") -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\kernelbase\process.c") -Destination (Join-Path $OutputDirectory "wine-process.c") -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\kernelbase\sync.c") -Destination (Join-Path $OutputDirectory "wine-sync.c") -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\bcryptprimitives\main.c") -Destination (Join-Path $OutputDirectory "wine-bcryptprimitives.c") -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory "dlls\kernelbase\kernelbase.h") -Destination $OutputDirectory -Force
Copy-Item -LiteralPath (Join-Path $WineDirectory 'include') -Destination $OutputDirectory -Recurse -Force
$patch = Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0001-wasm32-headers.patch'
git.exe -C $OutputDirectory apply --no-index --unsafe-paths $patch
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0002-wasm-directory-search.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0003-wasm-process-exports.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0004-wasm-shared-user-data.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0005-wasm-file-copy.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0006-wasm-temp-paths.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0007-wasm-counted-rename.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0008-wasm-drive-type.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0009-wasm-volume-path.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0010-wasm-final-file-name.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0011-wasm-file-storage-info.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0012-wasm-batch-metadata.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0013-wasm-file-allocation.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0014-wasm-memory-region-info.patch')
git.exe -C $OutputDirectory apply --no-index --unsafe-paths (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine\0015-wasm-named-objects.patch')
# Generate the COM type headers included by the complete WINE translation unit.
foreach ($name in @('wtypesbase', 'wtypes', 'unknwn', 'objidlbase', 'objidl', 'shtypes', 'propidl', 'oaidl')) {
    widl.exe --win32 --nostdinc -I "$OutputDirectory\include" -h -o "$OutputDirectory\include\$name.h" "$OutputDirectory\include\$name.idl"
}
