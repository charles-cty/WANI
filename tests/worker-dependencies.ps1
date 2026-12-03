param(
    [Parameter(Mandatory)][string]$Worker,
    [Parameter(Mandatory)][string]$Map,
    [Parameter(Mandatory)][string]$Dumpbin
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$imports = (& $Dumpbin /imports $Worker) -join "`n"
$libraries = @([regex]::Matches($imports, '(?im)^\s+([\w.-]+\.dll)\s*$') |
    ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
if ($libraries.Count -ne 1 -or $libraries[0] -ne 'ntdll.dll') {
    throw "Unexpected worker dependencies: $libraries"
}
$symbols = Get-Content -LiteralPath $Map -Raw
$image = [IO.File]::ReadAllBytes($Worker)
$pe = [BitConverter]::ToInt32($image, 0x3c)
if ([BitConverter]::ToUInt32($image, $pe) -ne 0x4550 -or
    [BitConverter]::ToUInt16($image, $pe + 24) -ne 0x20b) { throw 'Worker must be a PE32+ image' }
if ([BitConverter]::ToUInt16($image, $pe + 24 + 68) -ne 1) { throw 'Worker must use the native subsystem' }
$flags = [BitConverter]::ToUInt16($image, $pe + 24 + 70)
if (($flags -band 0x160) -ne 0x160) { throw 'Worker requires ASLR, high-entropy ASLR, and DEP' }
$sections = [BitConverter]::ToUInt16($image, $pe + 6)
$sectionTable = $pe + 24 + [BitConverter]::ToUInt16($image, $pe + 20)
for ($index = 0; $index -lt $sections; ++$index) {
    $characteristics = [BitConverter]::ToUInt32($image, $sectionTable + $index * 40 + 36)
    if (($characteristics -band 0xa0000000L) -eq 0xa0000000L) { throw 'Worker has a writable executable section' }
}
foreach ($required in @('__security_check_cookie', '__security_cookie')) {
    if ($symbols -notmatch "\b$required\b") { throw "Worker is missing stack protection symbol $required" }
}
if ($symbols -match '\b(fopen|fclose|fread|fseek|ftell|remove|rename|strtoll|strtoull|_errno|isspace)\b') {
    throw 'Unavailable host helper survived link-time elimination'
}
'Worker dependency checks passed'
