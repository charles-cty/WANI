param([Parameter(Mandatory)][string]$BuildDirectory)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-integration-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory "$root\input", "$root\output" | Out-Null

function Invoke-Wani([string]$Module, [bool]$Success, [switch]$Deadline, [string]$ExpectedError = '',
    [int]$TimeoutMs = 50, [string[]]$GuestArguments = @()) {
    "Running $Module (success expected: $Success)"
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $BuildDirectory 'wani.exe'))
    $start.UseShellExecute = $false
    $start.RedirectStandardError = $true
    $modulePath = if ([IO.Path]::IsPathFullyQualified($Module)) { $Module } else { Join-Path $BuildDirectory $Module }
    foreach ($argument in @('run', $modulePath, '--mount-ro', 'C:\', "$root", '--mount', 'C:\output', "$root\output", '--mount-ro', 'I:\', "$root\input", '--mount', 'O:\', "$root\output", '--cwd', 'C:\')) {
        $start.ArgumentList.Add($argument)
    }
    if ($Deadline) {
        foreach ($argument in @('--gas', '9223372036854775807', '--timeout-ms', "$TimeoutMs")) {
            $start.ArgumentList.Add($argument)
        }
    } elseif ($Module -eq 'spin.wasm') {
        $start.ArgumentList.Add('--gas')
        $start.ArgumentList.Add('10000')
    }
    if ($Module -eq 'memory_limit.wasm') {
        $start.ArgumentList.Add('--memory-mib')
        $start.ArgumentList.Add('1')
    }
    if ($Module -in @('abi_tests.wasm', 'abi_tests64.wasm')) {
        $start.ArgumentList.Add('--no-stdin')
        $start.ArgumentList.Add('--handles')
        $start.ArgumentList.Add('2')
    }
    if ($GuestArguments.Count) {
        $start.ArgumentList.Add('--')
        foreach ($argument in $GuestArguments) { $start.ArgumentList.Add($argument) }
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) {
            $process.Kill($true)
            $process.WaitForExit()
            throw "Runtime timed out for $Module"
        }
        $message = $errors.GetAwaiter().GetResult()
        if (($process.ExitCode -eq 0) -ne $Success) {
            throw "Unexpected result for ${Module}: exit $($process.ExitCode), $message"
        }
        if ($ExpectedError -and $message -notmatch $ExpectedError) { throw "Unexpected diagnostic: $message" }
        if ($Deadline -and $message -notmatch 'deadline exceeded') { throw "Wrong deadline failure: $message" }
        if (!$Deadline -and $Module -eq 'spin.wasm' -and $message -notmatch 'all fuel consumed') { throw "Wrong loop failure: $message" }
        if ($Module -eq 'bad_pointer.wasm' -and $message -notmatch 'invalid guest memory') {
            throw "Wrong invalid-pointer failure: $message"
        }
    } finally { $process.Dispose() }
}

try {
    $uppercase = 'win32\uppercase.wasm'
    [IO.File]::WriteAllBytes("$root\input\input.bin", [byte[]](97,66,0,122,255))
    Invoke-Wani $uppercase $true
    $actual = [Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\output.bin"))
    if ($actual -ne '4142005AFF') { throw "Incorrect binary transformation: $actual" }
    Invoke-Wani $uppercase $false
    if ([Convert]::ToHexString([IO.File]::ReadAllBytes("$root\output\output.bin")) -ne $actual) {
        throw 'Existing output changed after failed create'
    }
    Invoke-Wani abi_tests.wasm $true
    Invoke-Wani abi_tests64.wasm $true
    Invoke-Wani memory_limit.wasm $true
    Invoke-Wani standard_memory.wasm $true
    Invoke-Wani standard_shared_memory.wasm $true
    Invoke-Wani standard_zero.wasm $true
    Invoke-Wani standard_overflow.wasm $false -ExpectedError 'out of bounds memory access'
    foreach ($width in @(32, 64)) {
        foreach ($operation in @('copy', 'source', 'fill', 'init')) {
            Invoke-Wani "empty_${operation}${width}.wasm" $true
            Invoke-Wani "empty_${operation}_beyond${width}.wasm" $false -ExpectedError 'out of bounds memory access'
        }
    }
    Invoke-Wani native_vm64.wasm $true
    Invoke-Wani unknown_import.wasm $false -ExpectedError 'worker failed'
    # Structured malformed inputs cover parser boundaries, not arbitrary bytes.
    $corpus = @{
        'bad-magic' = [byte[]](0,97,115,0,1,0,0,0)
        'bad-version' = [byte[]](0,97,115,109,2,0,0,0)
        'truncated-section' = [byte[]](0,97,115,109,1,0,0,0,1,127)
        'missing-entry' = [byte[]](0,97,115,109,1,0,0,0)
    }
    foreach ($item in $corpus.GetEnumerator()) {
        $module = Join-Path $root ($item.Key + '.wasm')
        [IO.File]::WriteAllBytes($module, $item.Value)
        Invoke-Wani $module $false -ExpectedError 'AOT compilation failed'
    }
    Invoke-Wani bad_pointer.wasm $false
    Invoke-Wani bad_pointer64.wasm $false -ExpectedError 'invalid guest memory'
    Invoke-Wani bad_thread_id_pointer.wasm $false -ExpectedError 'out of bounds memory access'
    Invoke-Wani bad_thread_id_pointer64.wasm $false -ExpectedError 'out of bounds memory access'
    Invoke-Wani bad_info_pointer.wasm $false -ExpectedError 'invalid guest memory'
    Invoke-Wani bad_directory_pointer.wasm $false -ExpectedError 'invalid guest memory'
    Invoke-Wani bad_random_pointer.wasm $false -ExpectedError 'invalid guest memory'
    Invoke-Wani spin.wasm $false
    Invoke-Wani spin.wasm $false -Deadline
    Invoke-Wani 'win32\nt-files.wasm' $false -Deadline -TimeoutMs 1500 -GuestArguments 'wait'
    if (!(Test-Path -LiteralPath "$root\output\waiting")) { throw 'Guest deadline elapsed before the wait started' }
    # An exclusive open proves no worker or broker retains the guest input handle.
    $exclusive = [IO.File]::Open("$root\input\input.bin", 'Open', 'ReadWrite', 'None')
    $exclusive.Dispose()
    Remove-Item "$root\output\output.bin"
    $bytes = [byte[]]::new(200003)
    [Random]::new(7321).NextBytes($bytes)
    [IO.File]::WriteAllBytes("$root\input\input.bin", $bytes)
    Invoke-Wani $uppercase $true
    $actual = [IO.File]::ReadAllBytes("$root\output\output.bin")
    if ($actual.Length -ne $bytes.Length) { throw 'Output length changed' }
    for ($index = 0; $index -lt $bytes.Length; ++$index) {
        $expected = $bytes[$index]
        if ($expected -ge 97 -and $expected -le 122) { $expected -= 32 }
        if ($actual[$index] -ne $expected) { throw "Output mismatch at $index" }
    }
    'Runtime integration checks passed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
