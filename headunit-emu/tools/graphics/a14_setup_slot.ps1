# All emulator profiles share one local reservation. Release only after the
# owner returns and Windows, Docker and WSL all report the guests stopped.
function Test-A14PairIdle {
    $windowsGuest = Get-Process -Name qemu-system-x86_64,qemu-proven,gr86-radio-peer,paired-phone,wifi-group -ErrorAction SilentlyContinue
    $dockerGuest = & docker ps --filter ancestor=gr86-vmvga-emmc-probe:local -q
    if ($LASTEXITCODE -ne 0) { throw 'Docker guest state unavailable.' }
    $linuxGuest = & wsl.exe -d Ubuntu -- ps -C qemu-proven,qemu-system-x86_64,bt-controller -o pid=
    if ($LASTEXITCODE -notin @(0,1)) { throw 'WSL guest state unavailable.' }
    return -not ($windowsGuest -or $dockerGuest -or $linuxGuest)
}

# The live profile currently uses the RZ616 channel provider. A driver file
# can pass its hash check while Windows is still resetting the adapter.
# An idle (disconnected) radio is fine. Do not enable it or change settings.
function Get-A14ProjectionWifiState {
    $cards = @(Get-PnpDevice -Class Net -PresentOnly -ErrorAction Stop |
        Where-Object { $_.FriendlyName -match '^RZ616(?:\s|$)' })
    if ($cards.Count -ne 1) { return 'missing' }
    $card = $cards[0]
    if ([int]$card.Problem -eq 54) { return 'reset_54' }
    if ($card.Status -ne 'OK' -or [int]$card.Problem -ne 0) {
        return 'adapter_error'
    }
    $radios = @(Get-NetAdapter -Physical -ErrorAction Stop |
        Where-Object { $_.PnPDeviceID -eq $card.InstanceId })
    if ($radios.Count -ne 1 -or $radios[0].AdminStatus -ne 'Up' -or
        $radios[0].Status -notin @('Up','Disconnected')) {
        return 'interface_down'
    }
    if ((Get-Service -Name WlanSvc -ErrorAction Stop).Status -ne 'Running') {
        return 'wlan_stopped'
    }
    return 'ready'
}

function Assert-A14ProjectionWifi {
    switch (Get-A14ProjectionWifiState) {
        'ready'          { Write-Output 'GR86_PROJECTION wifi_device_ready=1' }
        'missing'        { throw 'Paired projection needs one present RZ616 adapter.' }
        'reset_54'       { throw 'Paired projection Wi-Fi device is unavailable (Windows Code 54).' }
        'interface_down' { throw 'Paired projection Wi-Fi interface is unavailable.' }
        'wlan_stopped'   { throw 'Paired projection requires the Windows WLAN service.' }
        default          { throw 'Paired projection Wi-Fi device is unavailable.' }
    }
}

function Invoke-A14SetupSlot {
    param(
        [Parameter(Mandatory=$true)][string]$Workspace,
        [Parameter(Mandatory=$true)][ValidatePattern('^GR86-A14-(Home|SDIO)-[a-f0-9]{32}$')][string]$Owner,
        [Parameter(Mandatory=$true)][ValidateSet('Home','SDIO')][string]$Role,
        [switch]$PairedPhone,
        [switch]$PairedProjection,
        [Parameter(Mandatory=$true)][scriptblock]$RunGuest
    )
    if ($PairedProjection -and ($Role -ne 'Home' -or $PairedPhone)) {
        throw 'Use the Home slot for paired projection without a separate Bluetooth link check.'
    }
    $lock = Join-Path $Workspace 'tmp\qemu_slot.lock'
    $stream = [IO.File]::Open($lock, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $launched = $false
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($Owner)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        if (!(Test-A14PairIdle)) { throw 'Shared QEMU setup is busy.' }
        if ($PairedProjection) {
            Write-Output "Reserved shared setup for A14 $Role. Paired phone projection uses Windows Bluetooth and a temporary Wi-Fi access point."
            Assert-A14ProjectionWifi
        } elseif ($PairedPhone) {
            Write-Output "Reserved shared setup for A14 $Role. One paired Bluetooth link check, no Wi-Fi."
        } else {
            Write-Output "Reserved shared setup for A14 $Role. No radio or phone access."
        }
        Push-Location -LiteralPath $Workspace
        try {
            $launched = $true
            & $RunGuest
        } finally {
            Pop-Location
        }
    } finally {
        $stream.Dispose()
        if ((!$launched -or (Test-A14PairIdle)) -and [IO.File]::ReadAllText($lock) -ceq $Owner) {
            Remove-Item -LiteralPath $lock
            Write-Output "Released A14 $Role reservation."
        } else {
            Write-Warning 'Shared setup still active or ownership changed. Reservation retained.'
        }
    }
}
