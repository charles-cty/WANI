param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [ValidateRange(3, 100)][int]$Iterations = 7,
    [string]$OutputFile
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Add-Type -TypeDefinition @'
public static class WaniBenchmarkOracle {
    public static byte[] Expected(byte[] input) {
        byte[] table = new byte[256];
        for (int i = 0; i < table.Length; ++i) table[i] = (byte)i;
        byte[] lower = System.Text.Encoding.ASCII.GetBytes("abcdefghijklmnopqrstuvwxyz");
        byte[] upper = System.Text.Encoding.ASCII.GetBytes("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        for (int i = 0; i < lower.Length; ++i) table[lower[i]] = upper[i];
        byte[] output = new byte[input.Length];
        for (int i = 0; i < input.Length; ++i) output[i] = table[input[i]];
        return output;
    }
}
'@
$BuildDirectory = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-benchmark-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
$rows = [Collections.Generic.List[object]]::new()
try {
    foreach ($size in @(0, 4096, (8 * 1024 * 1024))) {
        $data = [byte[]]::new($size)
        [Random]::new(271828).NextBytes($data)
        [IO.File]::WriteAllBytes("$root\input\input.bin", $data)
        $expected = [WaniBenchmarkOracle]::Expected($data)
        $expectedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($expected))
        # The first pair warms file and executable caches. Alternate order after it.
        for ($iteration = 0; $iteration -le $Iterations; ++$iteration) {
            $order = if ($iteration % 2) { @('wani', 'native') } else { @('native', 'wani') }
            foreach ($kind in $order) {
                $arguments = if ($kind -eq 'wani') {
                    @("$BuildDirectory\wani.exe", 'run', "$BuildDirectory\abi-benchmark.wasm", "$root\input", "$root\output")
                } else { @("$BuildDirectory\wani-native-benchmark.exe", "$root\input", "$root\output") }
                $measurement = & "$BuildDirectory\wani-measure.exe" @arguments
                $fields = $measurement.Split(',')
                $hash = (Get-FileHash -LiteralPath "$root\output\output.bin" -Algorithm SHA256).Hash
                if ($hash -ne $expectedHash) { throw "Incorrect benchmark output: $kind, $size bytes" }
                Remove-Item -LiteralPath "$root\output\output.bin"
                if ($iteration) {
                    $rows.Add([pscustomobject]@{
                        runtime = $kind; bytes = $size; iteration = $iteration
                        elapsed_ms = [double]::Parse($fields[0], [Globalization.CultureInfo]::InvariantCulture)
                        peak_job_commit_bytes = [long]$fields[1]
                    })
                }
            }
        }
    }
    if ($OutputFile) { $rows | Export-Csv -LiteralPath $OutputFile -NoTypeInformation }
    $rows | ConvertTo-Csv -NoTypeInformation
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
