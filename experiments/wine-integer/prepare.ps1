param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$WineDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$revision = '7384c8babcaa411a0014bf223068a633d7bfa899'
New-Item -ItemType Directory -Force $WineDirectory | Out-Null
foreach ($file in @('dlls/ntdll/large_int.c', 'COPYING.LIB')) {
    $destination = Join-Path $WineDirectory (Split-Path $file -Leaf)
    Invoke-WebRequest "https://raw.githubusercontent.com/wine-mirror/wine/$revision/$file" -OutFile $destination
}

$values = [Collections.Generic.List[UInt64]]::new()
foreach ($text in @('0', '1', '9', '10', '15', '16', '255', '256', '2147483647',
    '2147483648', '4294967295', '4294967296', '9223372036854775807',
    '9223372036854775808', '18446744073709551615')) {
    $values.Add([UInt64]::Parse($text))
}
$random = [Random]::new(20261112)
$bytes = [byte[]]::new(8)
for ($i = 0; $i -lt 128; ++$i) {
    $random.NextBytes($bytes)
    $values.Add([BitConverter]::ToUInt64($bytes))
}
$lines = [Collections.Generic.List[string]]::new()
$lines.Add('static const struct TestCase test_cases[] = {')
foreach ($value in $values) {
    foreach ($base in @(0, 2, 8, 10, 16, 1, 3, 36)) {
        $signedBits = [BitConverter]::ToInt64([BitConverter]::GetBytes($value))
        $expected = if ($base -in @(2, 8, 16)) {
            [Convert]::ToString($signedBits, $base).ToUpperInvariant()
        } else {
            $value.ToString([Globalization.CultureInfo]::InvariantCulture)
        }
        $lines.Add('    {UINT64_C(' + $value + '), ' + $base + ', "' + $expected + '"},')
    }
}
$lines.Add('};')
[IO.File]::WriteAllLines((Join-Path $OutputDirectory 'wine_cases.h'), $lines)
"WINE_CASES $($values.Count * 8)"

