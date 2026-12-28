param([Parameter(Mandatory)][string]$BuildDirectory, [string]$Backends = 'wani-native-pe')
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $true
$root = Join-Path ([IO.Path]::GetTempPath()) ('wani-machine-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $wani = Join-Path $BuildDirectory 'wani.exe'
    $profile = Join-Path $root 'guest.machine'
    & $wani machine template --output $profile
    & $wani machine validate $profile
    $before = [IO.File]::ReadAllText($profile)
    $rejected = $false
    try { & $wani machine template --output $profile }
    catch [System.Management.Automation.NativeCommandExitException] { $rejected = $LASTEXITCODE -eq 2 }
    if (!$rejected -or [IO.File]::ReadAllText($profile) -cne $before) { throw 'Existing machine profile was overwritten' }
    $observed = Join-Path $root 'observed.machine'
    & $wani machine probe --output $observed
    & $wani machine diff $observed $observed
    [IO.File]::WriteAllText("$root\data", 'data')
    foreach ($page in @(936, 65001)) {
        $settings = @"
WANI-MACHINE 1
nls.system_locale=zh-CN
nls.user_locale=de-DE
nls.ui_locale=ja-JP
nls.ansi_code_page=$page
nls.oem_code_page=$page
time.zone=UTC
storage.identity=scoped
storage.namespace=00112233445566778899aabbccddeeff
"@
        [IO.File]::WriteAllText($profile, $settings, [Text.UTF8Encoding]::new($false))
        & $wani machine validate $profile
        foreach ($backend in $Backends.Split(',')) {
            $command = 'run'
            $program = switch ($backend) {
                'wasm32' { Join-Path $BuildDirectory 'win32\machine-guest.wasm' }
                'wasm64' { Join-Path $BuildDirectory 'win64\machine-guest.wasm' }
                'wani-native-pe' { $command = 'run-pe'; Join-Path $BuildDirectory 'machine-guest.exe' }
                default { throw "Unknown machine test backend: $backend" }
            }
            if ($page -eq 936) { & $wani $command $program --memory-mib 128 -- default }
            & $wani $command $program --machine $profile --mount-ro 'C:\' $root --memory-mib 128 -- $page
        }
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
