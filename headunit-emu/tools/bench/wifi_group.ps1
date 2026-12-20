# Default to an offline preflight. The explicit switch publishes a short-lived
# lab network and displays its temporary secret in the local console only.
[CmdletBinding(DefaultParameterSetName='WiFi')]
param(
    [Parameter(ParameterSetName='WiFi')][switch]$FiveMinutes,
    [Parameter(ParameterSetName='Bluetooth',Mandatory=$true)][switch]$BluetoothPreflight,
    [Parameter(ParameterSetName='Visibility',Mandatory=$true)][switch]$BluetoothVisibility
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$metadata = 'C:\Program Files (x86)\Windows Kits\10\UnionMetadata\10.0.26100.0\Windows.winmd'
$source = Join-Path $PSScriptRoot 'wifi_group.cs'
$target = Join-Path $root 'tmp\wifi-group.exe'
if ($BluetoothPreflight) {
    $source = Join-Path $PSScriptRoot 'rfcomm_probe.cs'
    $target = Join-Path $root 'tmp\rfcomm-probe.exe'
}
if ($BluetoothVisibility) {
    $source = Join-Path $PSScriptRoot 'bluetooth_visibility.cs'
    $target = Join-Path $root 'tmp\bluetooth-visibility.exe'
}
Push-Location -LiteralPath $root
try {
    & "$compiler\csc.exe" /nologo /target:exe "/out:$target" "/reference:$metadata" "/reference:$compiler\System.Runtime.WindowsRuntime.dll" "/reference:$compiler\System.Runtime.dll" "/reference:$compiler\System.Runtime.InteropServices.WindowsRuntime.dll" $source
    if ($LASTEXITCODE -ne 0) { throw 'Radio bench build failed' }
    $mode = if ($FiveMinutes) { '--five-minutes' } else { '--preflight' }
    if ($BluetoothPreflight) { & $target }
    elseif ($BluetoothVisibility) { & $target --visibility }
    else { & $target $mode }
    if ($LASTEXITCODE -ne 0) { throw "Radio bench returned $LASTEXITCODE" }
} finally {
    Pop-Location
}
