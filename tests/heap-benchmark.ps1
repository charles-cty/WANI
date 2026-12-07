param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1, 100)][int]$Samples = 5,
    [ValidateRange(32, 256)][int]$MemoryMiB = 64,
    [ValidateSet(32, 64)][int]$AddressBits = 64,
    [ValidateSet('shrink', 'free', 'single', 'untouched', 'zero', 'full', 'survivors', 'private', 'small', 'pressure')]
    [string[]]$Scenarios = @('shrink', 'free', 'single', 'untouched', 'zero', 'full', 'survivors', 'private', 'small', 'pressure')
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-heap-benchmark-' + [guid]::NewGuid().ToString('N'))
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Use a new output directory to preserve previous samples.' }
$names = @('shrink', 'free', 'single', 'untouched', 'zero', 'full', 'survivors', 'private', 'small', 'pressure')
$rows = [Collections.Generic.List[object]]::new()
function Percentile($Values, [double]$Fraction) {
    $ordered = @($Values | Sort-Object)
    return $ordered[[Math]::Max(0, [Math]::Ceiling($ordered.Count * $Fraction) - 1)]
}
try {
    New-Item -ItemType Directory "$root\input", "$root\output", $output | Out-Null
    $compileOptions = @{
        SourceFiles = "$PSScriptRoot\heap-workloads.c"
        OutputFile = "$root\heap.wasm"
        WasiSdkDirectory = $WasiSdkDirectory
        SdkDirectory = "$build\win$AddressBits\sdk"
        AddressBits = $AddressBits
    }
    & "$source\scripts\compile-win32.ps1" @compileOptions
    & "$build\wani.exe" compile "$root\heap.wasm" --cache-dir "$root\cache"
    $workerName = if ($AddressBits -eq 64) { 'wani-worker.exe' } else { 'wani-worker32.exe' }
    $metadata = [ordered]@{
        StartedUtc = [DateTime]::UtcNow.ToString('o')
        AddressBits = $AddressBits
        MemoryMiB = $MemoryMiB
        Samples = $Samples
        Scenarios = $Scenarios
        OS = [Environment]::OSVersion.VersionString
        Compiler = @(& "$WasiSdkDirectory\bin\clang.exe" --version)
        WorkloadSha256 = (Get-FileHash -LiteralPath "$PSScriptRoot\heap-workloads.c").Hash
        AllocatorSha256 = (Get-FileHash -LiteralPath "$source\guest\process.c").Hash
        GuestLibrarySha256 = (Get-FileHash -LiteralPath "$build\win$AddressBits\sdk\lib\wani-win32.a").Hash
        ModuleSha256 = (Get-FileHash -LiteralPath "$root\heap.wasm").Hash
        RuntimeSha256 = (Get-FileHash -LiteralPath "$build\wani.exe").Hash
        WorkerSha256 = (Get-FileHash -LiteralPath (Join-Path $build $workerName)).Hash
        VmManagerSha256 = (Get-FileHash -LiteralPath "$source\src\host\windows\vm.cpp").Hash
        Timing = 'QPC phase intervals; excludes compile, startup, verification and commitment queries'
    }
    $metadata | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$output\metadata.json" -Encoding utf8
    for ($sample = 0; $sample -lt $Samples; ++$sample) {
        # Rotate order to reduce systematic ordering effects between scenarios.
        for ($position = 0; $position -lt $Scenarios.Count; ++$position) {
            $name = $Scenarios[($position + $sample) % $Scenarios.Count]
            $scenario = [Array]::IndexOf($names, $name)
            & "$build\wani.exe" run "$root\heap.wasm" --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --cache-dir "$root\cache" --cache require --memory-mib $MemoryMiB --gas 100000000000 --timeout-ms 60000 -- $scenario
            $bytes = [IO.File]::ReadAllBytes("$root\output\heap-workloads.bin")
            if ($bytes.Length -ne 16 * 16 * 8) { throw 'Invalid heap benchmark record length' }
            [IO.File]::WriteAllBytes("$output\$name-$sample.bin", $bytes)
            for ($cycle = 0; $cycle -lt 16; ++$cycle) {
                $v = @(for ($field = 0; $field -lt 16; ++$field) {
                    [BitConverter]::ToUInt64($bytes, ($cycle * 16 + $field) * 8)
                })
                if ($v[0] -ne 1 -or $v[1] -ne $scenario -or $v[2] -ne $cycle -or !$v[3]) {
                    throw 'Invalid heap benchmark record header'
                }
                $scale = 1000.0 / $v[3]
                $rows.Add([pscustomobject][ordered]@{
                    Scenario = $name; Sample = $sample; Cycle = $cycle; Cold = ($cycle -eq 0)
                    BeforeBytes = $v[4]; AllocatedBytes = $v[5]; ResizedBytes = $v[6]; ReleasedBytes = $v[7]
                    LiveBytes = $v[8]; AllocationMs = $v[9] * $scale; TouchMs = $v[10] * $scale
                    ResizeMs = $v[11] * $scale; FreeMs = $v[12] * $scale
                    TotalMs = ($v[9] + $v[10] + $v[11] + $v[12]) * $scale
                    Failures = $v[13]; Operations = $v[14]; Checksum = $v[15]
                })
            }
            # Preserve completed samples even if a later workload fails.
            $rows | Export-Csv -LiteralPath "$output\cycles.csv" -NoTypeInformation
        }
    }
    $summary = foreach ($name in $Scenarios) {
        $selected = @($rows | Where-Object Scenario -eq $name)
        $warm = @($selected | Where-Object { !$_.Cold })
        $sampleMeans = @($warm | Group-Object Sample | ForEach-Object {
            ($_.Group | Measure-Object TotalMs -Average).Average
        })
        [pscustomobject][ordered]@{
            Scenario = $name
            ColdMedianMs = Percentile @($selected | Where-Object Cold | ForEach-Object TotalMs) 0.5
            WarmSampleMedianMs = Percentile $sampleMeans 0.5
            WarmSampleMinMs = ($sampleMeans | Measure-Object -Minimum).Minimum
            WarmSampleMaxMs = ($sampleMeans | Measure-Object -Maximum).Maximum
            WarmCycleP95Ms = Percentile @($warm.TotalMs) 0.95
            AllocationMedianMs = Percentile @($warm.AllocationMs) 0.5
            TouchMedianMs = Percentile @($warm.TouchMs) 0.5
            ResizeMedianMs = Percentile @($warm.ResizeMs) 0.5
            FreeMedianMs = Percentile @($warm.FreeMs) 0.5
            FinalCommitMedianBytes = Percentile @($selected | Where-Object Cycle -eq 15 | ForEach-Object ReleasedBytes) 0.5
            MaxObservedCommitBytes = ($selected.AllocatedBytes + $selected.ResizedBytes + $selected.ReleasedBytes | Measure-Object -Maximum).Maximum
            Failures = ($selected | Measure-Object Failures -Sum).Sum
        }
    }
    $summary | Export-Csv -LiteralPath "$output\summary.csv" -NoTypeInformation
    $summary | Format-Table Scenario, WarmSampleMedianMs, WarmCycleP95Ms, FinalCommitMedianBytes
    "Benchmark results: $output"
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
