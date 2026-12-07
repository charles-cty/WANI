param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-lifecycle-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()

function Start-Session {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $BuildDirectory 'wani.exe'))
    $start.UseShellExecute = $false
    foreach ($argument in @('run', (Join-Path $BuildDirectory 'spin.wasm'), '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\',
        '--gas', '9223372036854775807', '--timeout-ms', '20000')) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    $processes.Add($process)
    return $process
}

function Find-Worker([Diagnostics.Process]$Parent) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.ElapsedMilliseconds -lt 5000) {
        if ($Parent.HasExited) { throw 'Broker exited before worker discovery' }
        $workers = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($Parent.Id) AND Name = 'wani-worker32.exe'")
        if ($workers.Count -eq 1) {
            $worker = [Diagnostics.Process]::GetProcessById([int]$workers[0].ProcessId)
            # Open the process handle now so PID reuse cannot alter later checks.
            $null = $worker.Handle
            $processes.Add($worker)
            return $worker
        }
        Start-Sleep -Milliseconds 20
    }
    throw 'Worker discovery timed out'
}

try {
    $first = Start-Session
    $firstWorker = Find-Worker $first
    $second = Start-Session
    $secondWorker = Find-Worker $second
    $firstWorker.Kill()
    if (!$first.WaitForExit(5000) -or $first.ExitCode -eq 0) { throw 'Broker failed to report abrupt worker death' }
    if ($second.HasExited -or $secondWorker.HasExited) { throw 'Unrelated session stopped' }
    $second.Kill()
    if (!$secondWorker.WaitForExit(5000)) { throw 'Worker survived broker termination' }
    # Interrupt different launch phases. Keep broker handles open to avoid PID reuse.
    # Atomic job assignment is the guarantee; timing variation probes its cleanup.
    foreach ($delay in @(0, 1, 2, 5, 10, 20, 0, 1, 2, 5, 10, 20)) {
        $interrupted = Start-Session
        if ($delay) { Start-Sleep -Milliseconds $delay }
        $interrupted.Kill()
        if (!$interrupted.WaitForExit(5000)) { throw 'Interrupted broker did not exit' }
        $remaining = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($interrupted.Id) AND Name = 'wani-worker32.exe'")
        foreach ($entry in $remaining) {
            $worker = Get-Process -Id ([int]$entry.ProcessId) -ErrorAction SilentlyContinue
            if ($worker) {
                $processes.Add($worker)
                if (!$worker.WaitForExit(5000)) { throw 'Worker survived interrupted startup' }
            }
        }
    }
    'Process lifecycle checks passed'
} finally {
    foreach ($process in $processes) {
        try {
            if (!$process.HasExited) { $process.Kill($true); $process.WaitForExit() }
        } finally { $process.Dispose() }
    }
    Remove-Item -LiteralPath $root -Recurse -Force
}
