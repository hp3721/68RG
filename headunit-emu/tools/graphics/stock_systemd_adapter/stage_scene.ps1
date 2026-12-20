# Stage the display observer and optional Mesa settings on a fresh emulator copy.
# Copy and hash through Windows so multi-GB input never crosses WSL in 4K reads.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$')][string]$AirBase,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$AirBaseSha256,
    [switch]$SoftwareClients,
    [switch]$PreloadMesa,
    [switch]$AfterWeston,
    [switch]$SkipPixmanBackground,
    [ValidateSet('128','192','208')][int]$BusTxKiB=128,
    [ValidateSet('stock','software','check','observe','surface')][string]$CarPlayVideo='stock',
    [switch]$ClockCheck,
    [switch]$AllowThreeGuestCpus,
    [switch]$PanelKeys,
    [switch]$ProcessLoad,
    [switch]$ProjectionLink,
    [switch]$ObserveUsbMedia,
    [switch]$RefreshCompositor
)
$ErrorActionPreference = 'Stop'
if ($PreloadMesa -and -not $SoftwareClients) {
    throw 'PreloadMesa requires the per-client software graphics overlay.'
}
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../..')).Path
Push-Location -LiteralPath $root
try {
    $base = Get-Item -LiteralPath $AirBase
    if ($base.Length -ne 3670016000 -or $base.LinkType -or $base.Directory.LinkType -or
        $base.Directory.Parent.FullName -ine (Join-Path $root 'tmp')) {
        throw 'Expected a regular A14 staged input in this workspace.'
    }
    $dir = 'tmp/stock-linux-pair.' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $work = New-Item -ItemType Directory -Path $dir
    $copy = Join-Path $work.FullName 'root-air-transmitter.img'
    [System.IO.File]::Copy($base.FullName,$copy,$false)
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash -ine $AirBaseSha256) {
        throw 'The new copy does not match the supplied pinned hash.'
    }
    foreach ($name in @('weston-before.ini','weston-after.ini')) {
        Copy-Item -LiteralPath (Join-Path $base.DirectoryName $name) -Destination $work.FullName
    }
    $clients = if ($PreloadMesa) { 'mesa-local' } elseif ($SoftwareClients) { 'mesa' } else { 'unchanged' }
    $work.Name | Set-Content -LiteralPath (Join-Path $work.FullName 'scene-stage.txt') -Encoding Ascii
    $display = if ($RefreshCompositor) { 'rebuild' } else { 'keep' }
    $order = if ($AfterWeston) { 'notify' } else { 'stock' }
    $background = if ($SkipPixmanBackground) { 'omit' } else { 'keep' }
    $clockMode = if ($ClockCheck) { 'measure' } else { 'off' }
    $cpuMode = if ($AllowThreeGuestCpus) { 'all3' } else { 'stock' }
    $keyMode = if ($PanelKeys) { 'panel' } else { 'off' }
    $loadMode = if ($ProcessLoad) { 'observe' } else { 'off' }
    $linkMode = if ($ProjectionLink) { 'isolated' } else { 'off' }
    $usbMode = if ($ObserveUsbMedia) { 'observe' } else { 'off' }
    wsl.exe -d Ubuntu -- bash tools/graphics/stock_systemd_adapter/stage_scene.sh $dir $clients $display $order $background $BusTxKiB $CarPlayVideo $clockMode $cpuMode $keyMode $loadMode $linkMode $usbMode
    if ($LASTEXITCODE -ne 0) { throw "Staging failed at $dir" }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash
    Write-Output "SCENE_BASE=$dir/root-air-transmitter.img"
    Write-Output "SCENE_SHA256=$hash"
} finally {
    Pop-Location
}
