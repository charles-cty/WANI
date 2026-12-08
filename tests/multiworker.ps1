param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-workers-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root, "$root\output" | Out-Null
try {
    foreach ($width in @(32,64)) {
        & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\multiworker.c" -OutputFile "$root\workers$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
    }
    foreach ($width in @(32,64)) {
        foreach ($mode in @('root','exit')) {
            Get-ChildItem -LiteralPath "$root\output" -File | Remove-Item -Force
            "WORKERS`t$width`t$mode"
            & "$build\wani.exe" run "$root\workers$width.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 256 --handles 256 --workers 8 --gas 4000000000000 --timeout-ms 60000 --process-report "$root\report.json" -- $mode 'C:\workers32.wasm' 'C:\workers64.wasm'
            $report = Get-Content -LiteralPath "$root\report.json" -Raw | ConvertFrom-Json
            if ($report.live -ne 0 -or $report.peak_live -lt 4) { throw 'Workers did not overlap or were not reclaimed.' }
            if ($report.host_active_processes -ne 0 -or $report.host_peak_memory -gt $report.host_memory_limit) {
                throw 'Native process-family job accounting differs.'
            }
            if ($report.host_total_processes -lt @($report.processes | Where-Object { $_.native_id }).Count) {
                throw 'Worker bypassed the outer process-family job.'
            }
            if (@($report.processes | Where-Object { $_.parent -gt 1 }).Count -eq 0) { throw 'Nested creation was not observed.' }
            # Job membership remains authoritative after Windows reuses a PID.
        }
        "WORKERS`t$width`tquota"
        & "$build\wani.exe" run "$root\workers$width.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 256 --handles 256 --workers 2 --gas 4000000000000 --timeout-ms 60000 --process-report "$root\report.json" -- quota 'C:\workers32.wasm' 'C:\workers64.wasm'
        $report = Get-Content -LiteralPath "$root\report.json" -Raw | ConvertFrom-Json
        if ($report.live -ne 0 -or $report.peak_live -ne 2) { throw 'Worker admission limit or reclamation failed.' }
    }
    [IO.File]::WriteAllBytes("$root\slow.exe", [byte[]](0x4d,0x5a,0,0,0,0,0,0))
    [IO.File]::WriteAllBytes("$root\model.ir", [byte[]](0))
    foreach ($width in @(32,64)) {
        Get-ChildItem -LiteralPath "$root\output" -File | Remove-Item -Force
        "WORKERS`t$width`tblocked-output"
        $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        foreach ($argument in @('run', "$root\workers$width.wasm", '--mount', 'C:\', $root,
            '--cwd', 'C:\', '--memory-mib', '256', '--handles', '256', '--workers', '8',
            '--gas', '4000000000000', '--timeout-ms', '15000', '--process-report', "$root\report.json",
            '--', 'blocked', 'C:\workers32.wasm', 'C:\workers64.wasm')) {
            $start.ArgumentList.Add($argument)
        }
        $process = [Diagnostics.Process]::Start($start)
        try {
            $errors = $process.StandardError.ReadToEndAsync()
            # Leave stdout unread so the child blocks in a native pipe write.
            if (!$process.WaitForExit(10000)) {
                $process.Kill($true)
                $process.WaitForExit()
                $markers = (Get-ChildItem -LiteralPath "$root\output" -File).Name -join ', '
                throw "A blocked child output stopped sibling progress ($markers): $($errors.GetAwaiter().GetResult())"
            }
            if ($process.ExitCode) { throw "Blocked-output family failed: $($errors.GetAwaiter().GetResult())" }
            $report = Get-Content -LiteralPath "$root\report.json" -Raw | ConvertFrom-Json
            if ($report.live -ne 0 -or $report.host_active_processes -ne 0 -or $report.peak_live -lt 3) {
                throw 'Blocked-output family did not overlap and reclaim its workers.'
            }
        } finally { $process.Dispose() }
    }
    foreach ($width in @(32,64)) {
        Get-ChildItem -LiteralPath "$root\output" -File | Remove-Item -Force
        "WORKERS`t$width`tcancel-compilation"
        & "$build\wani.exe" run "$root\workers$width.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 256 --handles 256 --workers 8 --gas 4000000000000 --timeout-ms 60000 --process-report "$root\report.json" --translator "$build\compiler-stall.exe" --translation-model "$root\model.ir" --translation-cache "$root\output" -- cancel 'C:\workers32.wasm' 'C:\workers64.wasm'
        $report = Get-Content -LiteralPath "$root\report.json" -Raw | ConvertFrom-Json
        if ($report.live -ne 0 -or $report.peak_live -lt 4) { throw 'Compilation cancellation leaked a process reservation.' }
        $compilerId = [int][IO.File]::ReadAllText("$root\output\compiler-started")
        if (!$compilerId -or $report.host_active_processes -ne 0) { throw 'Cancelled image compiler survived.' }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
