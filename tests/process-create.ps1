param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$WasiSdkDirectory
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$source = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-process-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root, "$root\output" | Out-Null
try {
    foreach ($width in @(32, 64)) {
        foreach ($fixture in @('child-process', 'process-create')) {
            & "$source\scripts\compile-win32.ps1" -SourceFiles "$source\tests\$fixture.c" -OutputFile "$root\$fixture$width.wasm" -AddressBits $width -WasiSdkDirectory $WasiSdkDirectory -SdkDirectory "$build\win$width\sdk"
        }
    }
    foreach ($parent in @(32, 64)) {
        & "$build\wani.exe" run "$root\process-create$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --cache-dir "$root\repeat-cache-$parent" --memory-mib 128 --gas 1000000000 --timeout-ms 120000 -- repeat
        foreach ($child in @(32, 64)) {
            "PROCESS`t$parent`t$child"
            $fuelReport = "$root\fuel-$parent-$child.json"
            & "$build\wani.exe" run "$root\process-create$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 128 --gas 1000000000 --timeout-ms 120000 --process-report $fuelReport -- fuel-repeat "C:\process-create$child.wasm"
            $accounting = Get-Content -LiteralPath $fuelReport -Raw | ConvertFrom-Json
            $children = @($accounting.processes | Where-Object parent -ne 0)
            if ($accounting.live -ne 0 -or $accounting.host_active_processes -ne 0 -or $children.Count -ne 100) {
                throw 'Repeated threaded children did not complete and release their workers.'
            }
            foreach ($record in $children) {
                if ($record.exit_code -ne 7 -or !$record.fuel_reported -or
                    $record.unused_fuel -le 0 -or $record.unused_fuel -gt $record.execution_fuel) {
                    throw 'Threaded process fuel report is missing or exceeds its execution grant.'
                }
            }
            # Suspended Stores execute no guest instructions. Their balances must
            # return with the main Store instead of losing half of each grant.
            foreach ($iteration in 4..99 | Where-Object { $_ % 5 -eq 4 }) {
                $record = $children[$iteration]
                if ($record.execution_fuel - $record.unused_fuel -gt 2000000) {
                    throw "A suspended thread lost unused process fuel: $($record.execution_fuel), $($record.unused_fuel)."
                }
            }
            # Blocked, computing, child exit, two competing exits, and four
            # competing exits. Scheduling can interrupt an unpublished Store;
            # these cases check exit and accounting bounds independently.
            foreach ($mode in @(4, 5, 6, 7, 9)) {
                $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
                $start.UseShellExecute = $false
                $start.RedirectStandardError = $true
                foreach ($argument in @('run', "$root\process-create$child.wasm", '--gas', '1000000000',
                    '--timeout-ms', '20000', '--process-report', "$root\compute-fuel.json", '--', 'fuel-child', "$mode")) {
                    $start.ArgumentList.Add($argument)
                }
                $process = [Diagnostics.Process]::Start($start)
                try {
                    $diagnostic = $process.StandardError.ReadToEndAsync()
                    if (!$process.WaitForExit(10000)) { $process.Kill($true); throw 'Process exit waited for a computing thread.' }
                    if ($process.ExitCode -ne 7 -or $diagnostic.GetAwaiter().GetResult()) {
                        throw 'Process exit during guest computation failed.'
                    }
                    $report = Get-Content -LiteralPath "$root\compute-fuel.json" -Raw | ConvertFrom-Json
                    $record = $report.processes[0]
                    if (!$record.fuel_reported -or $record.unused_fuel -le 0 -or $record.unused_fuel -gt $record.execution_fuel) {
                        throw 'Process exit during guest computation reported invalid fuel.'
                    }
                } finally { $process.Dispose() }
            }
            & "$build\wani.exe" run "$root\process-create$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 128 --gas 50000000000 --timeout-ms 60000 -- pipe-family "C:\process-create$child.wasm"
            Remove-Item -LiteralPath "$root\output\child-result.bin" -Force -ErrorAction SilentlyContinue
            & "$build\wani.exe" run "$root\process-create$parent.wasm" --mount 'C:\' $root --cwd 'C:\' --memory-mib 64 --gas 50000000000 --timeout-ms 60000 -- "C:\child-process$child.wasm"
            if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\child-result.bin")) -cne '13804100FF') {
                throw 'Child process output differs.'
            }
            Remove-Item -LiteralPath "$root\output\child-result.bin" -Force
            $cache = "$root\cache-$parent-$child"
            $run = @('run', "$root\process-create$parent.wasm", '--mount', 'C:\', $root, '--cwd', 'C:\',
                '--cache-dir', $cache, '--memory-mib', '64', '--gas', '50000000000', '--timeout-ms', '60000',
                '--process-report', "$root\cached-processes.json")
            & "$build\wani.exe" compile "$root\process-create$parent.wasm" --cache-dir $cache
            # A required parent entry must not permit compilation of a missing child.
            & "$build\wani.exe" @run --cache require -- "C:\child-process$child.wasm" reject
            & "$build\wani.exe" @run --cache auto -- "C:\child-process$child.wasm"
            $entries = @(Get-ChildItem -LiteralPath $cache -Filter '*.aot')
            if ($entries.Count -ne 2) { throw 'Parent and child cache entries were not created.' }
            $cacheHashes = @($entries | Get-FileHash | Sort-Object Path | Select-Object -ExpandProperty Hash)
            Remove-Item -LiteralPath "$root\output\child-result.bin" -Force
            & "$build\wani.exe" @run --cache require -- "C:\child-process$child.wasm"
            $requiredHashes = @(Get-ChildItem -LiteralPath $cache -Filter '*.aot' | Get-FileHash | Sort-Object Path | Select-Object -ExpandProperty Hash)
            if (($requiredHashes -join ',') -cne ($cacheHashes -join ',') -or
                [Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\child-result.bin")) -cne '13804100FF') {
                throw 'Required child cache changed its entries or execution result.'
            }
            Remove-Item -LiteralPath "$root\output\child-result.bin" -Force
            # Append a valid empty custom section. Behavior stays equal; identity changes.
            $variant = "$root\changed-child$child.wasm"
            $bytes = [IO.File]::ReadAllBytes("$root\child-process$child.wasm")
            [IO.File]::WriteAllBytes($variant, [byte[]]($bytes + [byte[]](0, 1, 0)))
            & "$build\wani.exe" @run --cache require -- "C:\changed-child$child.wasm" reject
            & "$build\wani.exe" @run --cache auto -- "C:\changed-child$child.wasm"
            Remove-Item -LiteralPath "$root\output\child-result.bin" -Force
        }
        foreach ($fuel in @(1, 2, 3)) {
            $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
            $start.UseShellExecute = $false
            $start.RedirectStandardError = $true
            foreach ($argument in @('run', "$root\process-create$parent.wasm", '--memory-mib', '64', '--gas', "$fuel")) {
                $start.ArgumentList.Add($argument)
            }
            $process = [Diagnostics.Process]::Start($start)
            try {
                $diagnostic = $process.StandardError.ReadToEndAsync()
                if (!$process.WaitForExit(15000)) { $process.Kill($true); throw 'Low-fuel child-capable image timed out.' }
                if ($process.ExitCode -ne 1 -or $diagnostic.GetAwaiter().GetResult() -notmatch 'all fuel consumed') {
                    throw "Low-fuel child-capable image returned the wrong failure: $parent, $fuel."
                }
            } finally { $process.Dispose() }
        }
        foreach ($mode in @('trap-heap', 'thread-trap-heap')) {
            $start = [Diagnostics.ProcessStartInfo]::new("$build\wani.exe")
            $start.UseShellExecute = $false
            $start.RedirectStandardError = $true
            foreach ($argument in @('run', "$root\process-create$parent.wasm", '--memory-mib', '64',
                '--gas', '50000000000', '--timeout-ms', '20000', '--process-report', "$root\trap-fuel.json", '--', $mode)) {
                $start.ArgumentList.Add($argument)
            }
            $process = [Diagnostics.Process]::Start($start)
            try {
                $diagnostic = $process.StandardError.ReadToEndAsync()
                if (!$process.WaitForExit(10000)) { $process.Kill($true); throw "Guest trap waited on a held heap lock: $parent, $mode." }
                $message = $diagnostic.GetAwaiter().GetResult()
                if ($process.ExitCode -ne 1 -or $message -notmatch 'unreachable' -or $message -match 'deadline exceeded') {
                    throw "Guest trap diagnostic differs: $parent, $mode, $message"
                }
                $report = Get-Content -LiteralPath "$root\trap-fuel.json" -Raw | ConvertFrom-Json
                $record = @($report.processes | Where-Object parent -eq 0)
                if ($record.Count -ne 1 -or $record[0].fuel_reported -or $record[0].unused_fuel -ne 0) {
                    throw 'An unexpected trap refunded unverified execution fuel.'
                }
            } finally { $process.Dispose() }
        }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
