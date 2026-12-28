param(
    [Parameter(Mandatory)][string]$WineDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$Win64
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
Get-Command widl.exe -ErrorAction Stop | Out-Null
$expectedWine = (Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'sdk\wine-revision.txt') -Raw).Trim()
if ((git.exe -C $WineDirectory rev-parse HEAD) -ne $expectedWine) {
    throw 'Unexpected WINE revision.'
}
if (git.exe -C $WineDirectory status --porcelain) {
    throw 'The WINE checkout must be unmodified.'
}
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$winePaths = @('COPYING.LIB', 'include', 'dlls/kernelbase/file.c', 'dlls/kernelbase/volume.c', 'dlls/kernelbase/memory.c',
    'dlls/kernelbase/process.c', 'dlls/kernelbase/sync.c', 'dlls/kernelbase/path.c', 'dlls/kernelbase/string.c', 'dlls/kernelbase/kernelbase.h', 'dlls/bcryptprimitives/main.c',
    'dlls/msvcrt', 'dlls/ucrtbase', 'dlls/ntdll/rtlbitmap.c', 'dlls/ntdll/actctx.c',
    'dlls/ntdll/ntdll_misc.h', 'dlls/ntdll/unixlib.h', 'dlls/ntdll/error.h', 'libs/musl')
$patchDirectory = Join-Path (Split-Path $PSScriptRoot -Parent) 'patches\wine'
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('wani-prepare-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
try {
    # Export the pinned files with their committed line endings.
    $archive = Join-Path $temporary 'wine.zip'
    git.exe -C $WineDirectory archive --format=zip "--output=$archive" HEAD -- @winePaths
    Expand-Archive -LiteralPath $archive -DestinationPath $OutputDirectory -Force
    Copy-Item -LiteralPath "$OutputDirectory\dlls\ntdll\error.h" -Destination "$OutputDirectory\include\wani-nt-error-table.h" -Force

    # Keep Git from discovering a parent checkout and filtering patch paths.
    $apply = @('-C', $OutputDirectory, "--git-dir=$OutputDirectory\.git", 'apply', '--no-index')
    # Map each byte to one character so only CRLF pairs change.
    $patchEncoding = [Text.Encoding]::Latin1
    foreach ($patch in Get-ChildItem -LiteralPath $patchDirectory -Filter '*.patch' -File | Sort-Object Name) {
        $normalizedPatch = Join-Path $temporary $patch.Name
        $contents = $patchEncoding.GetString([IO.File]::ReadAllBytes($patch.FullName))
        [IO.File]::WriteAllBytes($normalizedPatch, $patchEncoding.GetBytes($contents.Replace("`r`n", "`n")))
        git.exe @apply $normalizedPatch
    }
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
# Generate the COM type headers included by the complete WINE translation unit.
foreach ($name in @('wtypesbase', 'wtypes', 'unknwn', 'objidlbase', 'objidl', 'shtypes', 'propidl', 'oaidl', 'oleidl', 'servprov', 'msxml', 'urlmon')) {
    $widlArchitecture = if ($Win64) { '--win64' } else { '--win32' }
    widl.exe $widlArchitecture --nostdinc -I "$OutputDirectory\include" -h -o "$OutputDirectory\include\$name.h" "$OutputDirectory\include\$name.idl"
}
