param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-directory-' + [guid]::NewGuid().ToString('N'))
function Run([string]$Name, [bool]$Guest, [int]$AddressBits = 32) {
    $executable = if ($Guest) { "$BuildDirectory\wani.exe" } else { "$BuildDirectory\win32\$Name-native.exe" }
    $start = [Diagnostics.ProcessStartInfo]::new($executable)
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    if ($Guest) {
        foreach ($arg in @('run', "$BuildDirectory\win$AddressBits\$Name.wasm", "$root\input", "$root\output")) { $start.ArgumentList.Add($arg) }
        if ($Name -eq 'directory-policy') {
            $start.ArgumentList.Add('--memory-mib'); $start.ArgumentList.Add('1')
            $start.ArgumentList.Add('--handles'); $start.ArgumentList.Add('4096')
        }
    }
    $process = [Diagnostics.Process]::Start($start)
    $bytes = [IO.MemoryStream]::new()
    try {
        $copy = $process.StandardOutput.BaseStream.CopyToAsync($bytes)
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(20000)) { $process.Kill($true); throw "$Name timed out" }
        $null = $copy.GetAwaiter().GetResult()
        $message = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode) { throw "$Name guest=$Guest address_bits=$AddressBits failed: exit=$($process.ExitCode) $message" }
        return ,$bytes.ToArray()
    } finally { $bytes.Dispose(); $process.Dispose() }
}
function Records([byte[]]$Bytes) {
    $records = @{}
    $offset = 0
    while ($offset -lt $Bytes.Length) {
        if ($Bytes.Length - $offset -lt 12) { throw 'Truncated scan header' }
        $length = [BitConverter]::ToUInt32($Bytes, $offset)
        $size = [BitConverter]::ToUInt32($Bytes, $offset + 4)
        $attributes = [BitConverter]::ToUInt32($Bytes, $offset + 8)
        $offset += 12
        if (($length -band 1) -or !$length -or $length -gt $Bytes.Length - $offset) { throw 'Invalid scan name length' }
        $name = [Text.Encoding]::Unicode.GetString($Bytes, $offset, $length)
        if ($records.ContainsKey($name)) { throw "Duplicate scan entry: $name" }
        $records[$name] = "$size/$attributes"
        $offset += $length
    }
    return $records
}
try {
    New-Item -ItemType Directory "$root\input\empty", "$root\input\nested", "$root\output" | Out-Null
    for ($i = 0; $i -lt 300; ++$i) {
        [IO.File]::WriteAllBytes((Join-Path "$root\input" ('file{0:d3}.txt' -f $i)), [byte[]]::new($i))
    }
    $unicode = [string][char]0x03a9 + [char]::ConvertFromUtf32(0x1f600) + '.txt'
    [IO.File]::WriteAllText((Join-Path "$root\input" $unicode), 'unicode')
    [IO.File]::WriteAllText("$root\input\plain", 'no extension')
    [IO.File]::WriteAllBytes("$root\input\binary.bin", [byte[]](0,255,1))
    [IO.File]::WriteAllText("$root\input\nested\inside", 'nested')
    $null = Run 'directory' $false
    $null = Run 'directory' $true
    [IO.File]::WriteAllText("$root\input\nested\$([char]0x4e2d).txt", 'encoded name')
    $nativeTrace = Run 'nt-directory' $false
    foreach ($addressBits in 32, 64) {
        $guestTrace = Run 'nt-directory' $true $addressBits
        if ([Convert]::ToHexString($nativeTrace) -cne [Convert]::ToHexString($guestTrace)) {
            throw "Native and wasm$addressBits file metadata or NT directory results differ"
        }
    }
    $native = Records (Run 'scan' $false)
    $guest = Records (Run 'scan' $true)
    $expected = @(Get-ChildItem -LiteralPath "$root\input" -Force)
    if ($native.Count -ne $expected.Count -or $guest.Count -ne $expected.Count) { throw 'Missing scan entries' }
    foreach ($entry in $expected) {
        if (!$guest.ContainsKey($entry.Name) -or $guest[$entry.Name] -cne $native[$entry.Name]) { throw "Scan differs: $($entry.Name)" }
        if (!$entry.PSIsContainer -and $guest[$entry.Name] -cne "$($entry.Length)/$([uint32]$entry.Attributes)") { throw "Scan oracle differs: $($entry.Name)" }
    }
    New-Item -ItemType Directory "$root\external" | Out-Null
    [IO.File]::WriteAllText("$root\external\secret", 'outside')
    New-Item -ItemType Junction -Path "$root\input\junction", "$root\output\junction" -Target "$root\external" | Out-Null
    $null = Run 'directory-policy' $true
    if ((Test-Path -LiteralPath "$root\input\denied") -or
        (Test-Path -LiteralPath "$root\external\denied")) {
        throw 'Directory creation escaped the output grant'
    }
    'Directory search and scanner native/WASM comparisons passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
