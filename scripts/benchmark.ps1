param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Quick', 'Full')][string]$Profile = 'Quick',
    [ValidateRange(0, 100)][int]$Samples = 0,
    [ValidateRange(0, 65)][int]$Cycles = 0,
    [string[]]$Workloads,
    [string]$WasiSdkDirectory,
    [string]$SourceRevision,
    [switch]$SkipHeap
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$Samples) { $Samples = if ($Profile -eq 'Full') { 7 } else { 3 } }
if (!$Cycles) { $Cycles = if ($Profile -eq 'Full') { 17 } else { 5 } }
if ($Samples -lt 3 -or $Cycles -lt 2) { throw 'Use at least three independent samples and two cycles.' }
if ($Profile -eq 'Full' -and !$SkipHeap -and !$WasiSdkDirectory) { throw 'Full includes heap benchmarks; supply WasiSdkDirectory or SkipHeap.' }
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Use a new output directory to preserve previous samples.' }
$cases = @((Import-PowerShellDataFile "$source\benchmarks\workloads.psd1").Workloads)
if ($Workloads) {
    foreach ($name in $Workloads) { if ($name -notin $cases.Name) { throw "Unknown workload: $name" } }
    $cases = @($cases | Where-Object Name -in $Workloads)
}
if ($Profile -eq 'Full') {
    foreach ($case in $cases) { if ($case.Id -ne 0) { $case.Count = [Math]::Min(4000000, $case.Count * 4) } }
}
if (!('WaniPerformanceOracle' -as [type])) { Add-Type -Path "$source\benchmarks\oracle.cs" }
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-performance-' + [guid]::NewGuid().ToString('N'))
$sessions = [Collections.Generic.List[object]]::new()
$cycleRows = [Collections.Generic.List[object]]::new()
$runtimeOrder = @('native', 'wasm32', 'wasm64')

function Measure-Session([string[]]$Arguments, [string]$ResourceLog) {
    foreach ($path in @("$root\phases.json", "$root\output\performance.bin")) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    $options = if ($ResourceLog) { @('--sample-memory', $ResourceLog) } else { @() }
    $text = & "$build\wani-measure.exe" @options @Arguments
    $result = $text | ConvertFrom-Json
    if ($result.schema -ne 1 -or $result.elapsed_ms -le 0) { throw 'Invalid process measurement' }
    return $result
}
function Save-Session($Measurement, [string]$Kind, [string]$Runtime, [string]$Name, [int]$Sample, $Phases = $null) {
    $row = [ordered]@{ Kind = $Kind; Runtime = $Runtime; Workload = $Name; Sample = $Sample }
    foreach ($property in $Measurement.PSObject.Properties) { $row[$property.Name] = $property.Value }
    foreach ($field in @('cache', 'module_ms', 'prepare_ms', 'compile_ms', 'worker_ms', 'artifact_bytes')) {
        $row[$field] = if ($Phases) { $Phases.$field } else { $null }
    }
    $sessions.Add([pscustomobject]$row)
}
function Phases([string]$Expected) {
    $value = Get-Content -LiteralPath "$root\phases.json" -Raw | ConvertFrom-Json
    if ($value.cache -ne $Expected -or ($Expected -eq 'hit' -and $value.compile_ms -ne 0)) {
        throw "Unexpected compiler activity: expected $Expected"
    }
    return $value
}
function Read-Cycles($Case, [string]$Runtime, [int]$Sample, [string]$Kind) {
    if ($Case.Id -in @(20, 21)) {
        [WaniPerformanceOracle]::CheckWritten([IO.File]::ReadAllBytes("$root\output\scratch.bin"), $Case.Count, $Case.BytesPerUnit)
        Remove-Item -LiteralPath "$root\output\scratch.bin"
    }
    $expected = [WaniPerformanceOracle]::Expected($Case.Id, $Case.Count)
    $bytes = [IO.File]::ReadAllBytes("$root\output\performance.bin")
    if ($bytes.Length -ne $Cycles * 64) { throw 'Invalid workload record size' }
    [IO.File]::WriteAllBytes("$output\records\$Kind-$Runtime-$($Case.Name)-$Sample.bin", $bytes)
    for ($cycle = 0; $cycle -lt $Cycles; ++$cycle) {
        $v = @(for ($field = 0; $field -lt 8; ++$field) { [BitConverter]::ToUInt64($bytes, $cycle * 64 + $field * 8) })
        if ($v[0] -ne 1 -or $v[1] -ne $Case.Id -or $v[2] -ne $cycle -or !$v[3] -or
            $v[5] -ne $Case.Count -or $v[6] -ne $expected -or $v[7] -ne 1) { throw "Workload oracle failed: $Runtime $($Case.Name) cycle $cycle" }
        if ($Kind -eq 'run') {
            $cycleRows.Add([pscustomobject]@{
                Runtime = $Runtime; Workload = $Case.Name; Sample = $Sample; Cycle = $cycle
                Warmup = ($cycle -eq 0); Milliseconds = 1000.0 * $v[4] / $v[3]
                Units = $v[5]; Unit = $Case.Unit; Checksum = $v[6]
            })
        }
    }
}
function Median($Values) {
    $sorted = @($Values | Sort-Object)
    $middle = [int][Math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2) { return $sorted[$middle] }
    return ($sorted[$middle - 1] + $sorted[$middle]) / 2
}
try {
    New-Item -ItemType Directory "$root\input", "$root\output", $output, "$output\records" | Out-Null
    $files = @('wani.exe', 'wani-aot.exe', 'wani-worker.exe', 'wani-worker32.exe', 'wani-measure.exe',
        'wani-workloads-native.exe', 'wani-native-benchmark.exe', 'workloads32.wasm', 'workloads64.wasm',
        'abi-benchmark.wasm', 'abi-benchmark64.wasm')
    $hashes = [ordered]@{}
    foreach ($file in $files) { $hashes[$file] = (Get-FileHash -LiteralPath "$build\$file").Hash }
    $metadata = [ordered]@{
        Schema = 1; StartedUtc = [DateTime]::UtcNow.ToString('o'); Profile = $Profile
        Samples = $Samples; Cycles = $Cycles; Cases = $cases; Binaries = $hashes
        Build = (Get-Content -LiteralPath "$build\performance-build.json" -Raw | ConvertFrom-Json)
        SourceRevision = $SourceRevision
        OS = [Environment]::OSVersion.VersionString; CPU = @(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors)
        PowerPlan = @(& powercfg.exe /getactivescheme)
        SourceHashes = @('CMakeLists.txt', 'benchmarks/workloads.c', 'benchmarks/workloads.psd1', 'benchmarks/oracle.cs', 'benchmarks/measure.cpp', 'scripts/benchmark.ps1') |
            ForEach-Object { @{ Path = $_; Hash = (Get-FileHash -LiteralPath (Join-Path $source $_)).Hash } }
        Cache = 'Private temporary directory; compile/off and run/require are separate measurements'
        Timing = 'Cycle zero is warmup. Independent process samples; resource sampling is a separate run.'
        Gas = 100000000000; MemoryMiB = 64; WriteMiB = 512; FileCache = 'Warm; no cold-disk claim'
    }
    if ($WasiSdkDirectory) { $metadata['WasiCompiler'] = @(& "$WasiSdkDirectory\bin\clang.exe" --version) }
    $metadata | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$output\metadata.json" -Encoding utf8

    # Compilation measurements never consult or populate the cache.
    foreach ($width in @(32, 64)) {
        $abiName = if ($width -eq 32) { 'abi-benchmark.wasm' } else { 'abi-benchmark64.wasm' }
        foreach ($module in @(@{ Name = 'abi'; Path = $abiName }, @{ Name = 'win32'; Path = "workloads$width.wasm" })) {
            for ($sample = -1; $sample -lt $Samples; ++$sample) {
                $measurement = Measure-Session @("$build\wani.exe", 'compile', "$build\$($module.Path)", '--cache', 'off', '--metrics', "$root\phases.json")
                $phases = Phases off
                if ($sample -ge 0) { Save-Session $measurement compile "wasm$width" $module.Name $sample $phases }
            }
            & "$build\wani.exe" compile "$build\$($module.Path)" --cache-dir "$root\cache"
        }
    }
    [IO.File]::WriteAllBytes("$root\input\input.bin", [WaniPerformanceOracle]::Input(1048576))
    for ($sample = 0; $sample -lt $Samples; ++$sample) {
        for ($position = 0; $position -lt $cases.Count; ++$position) {
            $case = $cases[($position + $sample) % $cases.Count]
            for ($order = 0; $order -lt $runtimeOrder.Count; ++$order) {
                $runtime = $runtimeOrder[($order + $sample + $position) % $runtimeOrder.Count]
                if ($case.ContainsKey('Runtimes') -and $runtime -notin $case.Runtimes) { continue }
                $guestArgs = @([string]$case.Id, [string]$case.Count, [string]$Cycles)
                $arguments = if ($runtime -eq 'native') {
                    @("$build\wani-workloads-native.exe") + $guestArgs + @("$root\input\input.bin", "$root\output\performance.bin", "$root\output\scratch.bin")
                } else {
                    $width = $runtime.Substring(4)
                    @("$build\wani.exe", 'run', "$build\workloads$width.wasm", '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\',
                        '--cache-dir', "$root\cache", '--cache', 'require', '--metrics', "$root\phases.json",
                        '--memory-mib', '64', '--write-mib', '512', '--gas', '100000000000', '--timeout-ms', '120000', '--') +
                        $guestArgs + @('input\input.bin', 'output\performance.bin', 'output\scratch.bin')
                }
                Write-Host "Performance: $runtime $($case.Name) sample $sample"
                $measurement = Measure-Session $arguments
                $phases = if ($runtime -ne 'native') { Phases hit } else { $null }
                Save-Session $measurement run $runtime $case.Name $sample $phases
                Read-Cycles $case $runtime $sample run
                # Sampling runs are separate so observation does not change timing samples.
                if ($Profile -eq 'Full' -and $sample -eq 0) {
                    $measurement = Measure-Session $arguments -ResourceLog "$output\records\resources-$runtime-$($case.Name).csv"
                    $phases = if ($runtime -ne 'native') { Phases hit } else { $null }
                    Save-Session $measurement resources $runtime $case.Name $sample $phases
                    Read-Cycles $case $runtime $sample resources
                }
            }
        }
        $sessions | Export-Csv -LiteralPath "$output\sessions.csv" -NoTypeInformation
        $cycleRows | Export-Csv -LiteralPath "$output\cycles.csv" -NoTypeInformation
    }

    # Retain the independent native file-authority comparison and output oracle.
    foreach ($size in @(0, 4096, 8388608)) {
        $inputBytes = [WaniPerformanceOracle]::Input($size)
        [IO.File]::WriteAllBytes("$root\input\input.bin", $inputBytes)
        $expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([WaniPerformanceOracle]::Uppercase($inputBytes)))
        for ($sample = -1; $sample -lt $Samples; ++$sample) {
            for ($position = 0; $position -lt $runtimeOrder.Count; ++$position) {
                $runtime = $runtimeOrder[($position + $sample + 1) % $runtimeOrder.Count]
                $arguments = if ($runtime -eq 'native') {
                    @("$build\wani-native-benchmark.exe", "$root\input", "$root\output")
                } else {
                    $module = if ($runtime -eq 'wasm32') { 'abi-benchmark' } else { 'abi-benchmark64' }
                    @("$build\wani.exe", 'run', "$build\$module.wasm", '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\',
                        '--cache-dir', "$root\cache", '--cache', 'require', '--metrics', "$root\phases.json")
                }
                $measurement = Measure-Session $arguments
                $phases = if ($runtime -ne 'native') { Phases hit } else { $null }
                if ((Get-FileHash -LiteralPath "$root\output\output.bin").Hash -ne $expected) { throw 'Uppercase output differs from oracle' }
                Remove-Item -LiteralPath "$root\output\output.bin"
                if ($sample -ge 0) { Save-Session $measurement run $runtime "uppercase-$size" $sample $phases }
            }
        }
    }
    $sessions | Export-Csv -LiteralPath "$output\sessions.csv" -NoTypeInformation
    $summary = foreach ($group in ($cycleRows | Where-Object { !$_.Warmup } | Group-Object Runtime, Workload)) {
        $means = @($group.Group | Group-Object Sample | ForEach-Object { ($_.Group | Measure-Object Milliseconds -Average).Average })
        $median = Median $means
        [pscustomobject]@{
            Runtime = $group.Group[0].Runtime; Workload = $group.Group[0].Workload; Samples = $means.Count
            MedianProcessMeanMs = $median; MinimumProcessMeanMs = ($means | Measure-Object -Minimum).Minimum
            MaximumProcessMeanMs = ($means | Measure-Object -Maximum).Maximum
            UnitsPerSecond = if ($median -gt 0 -and $group.Group[0].Workload -ne 'empty') { $group.Group[0].Units * 1000 / $median } else { $null }
            Unit = $group.Group[0].Unit
        }
    }
    $summary | Export-Csv -LiteralPath "$output\summary.csv" -NoTypeInformation
    $sessionSummary = foreach ($group in ($sessions | Group-Object Kind, Runtime, Workload)) {
        [pscustomobject]@{
            Kind = $group.Group[0].Kind; Runtime = $group.Group[0].Runtime; Workload = $group.Group[0].Workload
            Samples = $group.Count; MedianElapsedMs = Median $group.Group.elapsed_ms
            MedianCpuMs = Median @($group.Group | ForEach-Object { $_.user_ms + $_.kernel_ms })
            MedianPeakJobCommitBytes = Median $group.Group.peak_job_commit_bytes
        }
    }
    $sessionSummary | Export-Csv -LiteralPath "$output\session-summary.csv" -NoTypeInformation
    if ($Profile -eq 'Full' -and !$SkipHeap) {
        foreach ($width in @(32, 64)) {
            & "$source\tests\heap-benchmark.ps1" -BuildDirectory $build -WasiSdkDirectory $WasiSdkDirectory -AddressBits $width -Samples $Samples -OutputDirectory "$output\heap$width"
        }
    }
    $metadata['CompletedUtc'] = [DateTime]::UtcNow.ToString('o')
    $metadata | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$output\metadata.json" -Encoding utf8
    $summary | Format-Table Runtime, Workload, MedianProcessMeanMs, UnitsPerSecond
} finally { if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force } }
