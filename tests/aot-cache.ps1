param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-cache-test-' + [guid]::NewGuid().ToString('N'))
function Compile([string]$Module, [string]$Policy, [string]$Expected) {
    $options = @('--cache-dir', "$root\cache", '--metrics', "$root\metrics.json")
    if ($Policy) { $options += @('--cache', $Policy) }
    & "$build\wani.exe" compile $Module @options
    $result = Get-Content -LiteralPath "$root\metrics.json" -Raw | ConvertFrom-Json
    if ($result.cache -ne $Expected -or !$result.artifact_bytes -or
        ($Expected -eq 'hit' -and $result.compile_ms -ne 0)) { throw 'Incorrect cache metrics' }
    return $result
}
function Reject([string[]]$Arguments, [string]$Message, [string]$Executable = "$build\wani.exe") {
    $PSNativeCommandUseErrorActionPreference = $false
    $diagnostic = & $Executable @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -or $diagnostic -notmatch $Message) { throw "Expected rejection: $Message; $diagnostic" }
}
try {
    New-Item -ItemType Directory "$root\input", "$root\output", "$root\bin" | Out-Null
    $module = "$build\standard_zero.wasm"
    # The 111-byte zero module can finish before the Windows deadline thread runs.
    Reject @('run', "$build\abi_tests.wasm", '--cache', 'off', '--timeout-ms', '1') 'AOT compilation deadline exceeded'
    Reject @('compile', $module, '--cache', 'refresh') 'Unknown cache policy'
    Reject @('run', $module, '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\', '--cache', 'refresh') 'Unknown cache policy'
    Reject @('compile', $module, '--cache-dir', "$root\cache", '--cache', 'require') 'missing'
    $null = Compile $module '' miss
    $null = Compile $module require hit
    Copy-Item -LiteralPath $module -Destination "$root\renamed.wasm"
    $null = Compile "$root\renamed.wasm" auto hit
    & "$build\wani.exe" run $module --mount-ro 'C:\' "$root" --mount 'C:\output' "$root\output" --mount-ro 'I:\' "$root\input" --mount 'O:\' "$root\output" --cwd 'C:\' --cache-dir "$root\cache" --cache require --metrics "$root\metrics.json"
    $run = Get-Content -LiteralPath "$root\metrics.json" -Raw | ConvertFrom-Json
    if ($run.cache -ne 'hit' -or $run.compile_ms -ne 0 -or $run.worker_ms -le 0) { throw 'Cached execution failed' }
    $first = Get-ChildItem -LiteralPath "$root\cache" -Filter '*.aot' | Select-Object -First 1
    $hash = (Get-FileHash -LiteralPath $first.FullName).Hash
    $null = Compile $module off off
    if ((Get-FileHash -LiteralPath $first.FullName).Hash -ne $hash) { throw 'Cache off changed the cache' }
    # A different module with the same path must miss, even if size/time are preserved.
    $originalTime = [IO.File]::GetLastWriteTimeUtc("$root\renamed.wasm")
    $bytes = [IO.File]::ReadAllBytes($module)
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes("$root\renamed.wasm", $bytes)
    [IO.File]::SetLastWriteTimeUtc("$root\renamed.wasm", $originalTime)
    Reject @('compile', "$root\renamed.wasm", '--cache-dir', "$root\cache", '--cache', 'require') 'missing'
    foreach ($width in @(32, 64)) {
        $name = if ($width -eq 32) { 'abi_tests' } else { 'abi_tests64' }
        $result = Compile "$build\$name.wasm" auto miss
        if ($result.address_bits -ne $width) { throw 'Incorrect cached address width' }
        $null = Compile "$build\$name.wasm" require hit
    }
    # A sealed payload from a different module must fail authentication.
    $other = Get-ChildItem -LiteralPath "$root\cache" -Filter '*.aot' | Where-Object Name -ne $first.Name | Select-Object -First 1
    Copy-Item -LiteralPath $other.FullName -Destination $first.FullName -Force
    Reject @('compile', $module, '--cache-dir', "$root\cache", '--cache', 'require') 'authentication failed'
    Remove-Item -LiteralPath $first.FullName
    Reject @('compile', $module, '--cache-dir', "$root\cache", '--cache', 'require') 'missing'
    $null = Compile $module '' miss
    $null = Compile $module require hit
    $bytes = [IO.File]::ReadAllBytes($first.FullName)
    $bytes[[int]($bytes.Length / 2)] = $bytes[[int]($bytes.Length / 2)] -bxor 1
    [IO.File]::WriteAllBytes($first.FullName, $bytes)
    $damagedHash = (Get-FileHash -LiteralPath $first.FullName).Hash
    Reject @('compile', $module, '--cache-dir', "$root\cache", '--cache', 'auto') 'authentication failed'
    if ((Get-FileHash -LiteralPath $first.FullName).Hash -ne $damagedHash) { throw 'Rejected cache entry was changed' }
    Remove-Item -LiteralPath $first.FullName
    $null = Compile $module '' miss
    $null = Compile $module require hit
    # An otherwise executable PE with changed bytes must use a new compiler key.
    Copy-Item -LiteralPath "$build\wani.exe", "$build\wani-aot.exe" -Destination "$root\bin"
    $stream = [IO.File]::OpenWrite("$root\bin\wani-aot.exe")
    try { $null = $stream.Seek(0, [IO.SeekOrigin]::End); $stream.WriteByte(0) } finally { $stream.Dispose() }
    Reject @('compile', $module, '--cache-dir', "$root\cache", '--cache', 'require') 'missing' "$root\bin\wani.exe"
    Remove-Item -LiteralPath "$root\cache" -Recurse -Force
    $processes = @()
    try {
        foreach ($index in 0..3) {
            $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
            $start.UseShellExecute = $false
            foreach ($value in @('compile', $module, '--cache-dir', "$root\cache")) { $start.ArgumentList.Add($value) }
            $processes += [Diagnostics.Process]::Start($start)
        }
        foreach ($process in $processes) {
            if (!$process.WaitForExit(30000) -or $process.ExitCode -ne 0) { throw 'Concurrent cache publication failed' }
        }
    } finally {
        foreach ($process in $processes) { if (!$process.HasExited) { $process.Kill($true) }; $process.Dispose() }
    }
    $null = Compile $module require hit
    if (@(Get-ChildItem -LiteralPath "$root\cache" -Filter '*.tmp').Count) { throw 'Temporary cache file leaked' }
    'AOT cache integration passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
