# SPDX-License-Identifier: Apache-2.0
# Each WANI backend is distinct from the direct Windows reference.
function Get-WaniTestBackends([string]$BuildDirectory) {
    $targets = @('windows-reference', 'wasm32', 'wasm64')
    if (Test-Path -LiteralPath "$BuildDirectory\wani-worker-pe.exe") {
        $targets += @('wani-native', 'wani-native-pe')
    }
    return $targets
}
