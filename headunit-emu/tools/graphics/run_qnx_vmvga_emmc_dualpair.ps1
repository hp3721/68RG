# Bounded QNX host + stock Linux systemd pair in one offline Docker namespace.
# Coordinate the shared QEMU slot before running. No physical firmware writes.
param(
    [Parameter(Mandatory = $true)][string]$DiagnosticRoot,
    [string]$CardCopy = '',
    [int]$FactoryPort = 18213,
    [switch]$UsePrivateHdaProbe,
    [switch]$UsePrivateHdaRirbProbe,
    [switch]$UseEs1370BusProxyProbe,
    [switch]$UseAplUart5aee,
    [switch]$UseAplUart5ac0,
    [switch]$IntegratedCid,
    [switch]$UseCidCacheQemu,
    [switch]$ExposeCidCacheViewer,
    [int]$CidCacheViewerPort = 15900,
    [switch]$CachePreflightOnly,
    [switch]$UseStockAirTransmitter,
    [switch]$ObserveCidServiceGate,
    [switch]$ObserveCidSlm,
    [switch]$TraceCidGpioValue,
    [switch]$ObserveWindowRouterSpawn,
    [switch]$ObserveVehicleBootGates,
    [switch]$ObserveSlaveControllerGate,
    [switch]$PassiveStockObservation,
    [switch]$PersistentSerialRpc,
    [int]$SessionSec = 900,
    [switch]$EarlyServiceObserver,
    [string]$CidHelperPath = '',
    [string]$CidHelperSha256 = '',
    [string]$CidScreenConf = '',
    [int]$DurationSec = 210,
    [string]$AirBase = '',
    [string]$AirBaseSha256 = '',
    [switch]$ObservePowerUart,
    [switch]$ModelColdBoot,
    [switch]$UseAplUart5abc,
    [switch]$UseAplI2c,
    [switch]$UseAplVtd,
    [switch]$UseAplSpi,
    [string]$AirPathPlugin = '',
    [string]$AirPathSha256 = '',
    [switch]$AcknowledgeColdBoot,
    [switch]$ModelAccessoryPower,
    [switch]$ModelUartRtc,
    [switch]$ModelPanel,
    [switch]$TracePowerReads,
    [switch]$SingleThreadTcg,
    [switch]$UsePitClock,
    [switch]$QuietVmvga,
    [switch]$RamQnxInputs,
    [switch]$EmmcSlot3,
    [switch]$StartLinuxOnHostReady,
    [ValidateSet('stock','counts','batch','classified','handshake','irq','madt')][string]$EmmcMode='stock',
    [switch]$ObserveLinuxHome,
    [switch]$WhpxLinux,
    [switch]$UseUnixLink,
    [ValidateSet('2','3')][int]$LinuxCpus=2,
    [ValidateSet('default','tsc','a14')][string]$LinuxClock='default',
    [ValidateSet('default','0','1')][string]$DrmCpu='default',
    [ValidateSet('off','home','slm','minute')][string]$SettingsProbe='off',
    [switch]$ShowLinuxWindow,
    [switch]$RamFactoryTap,
    [ValidateSet('1024','2048','3072')][int]$LinuxMemoryMiB=1024,
    [switch]$TestUsbMedia,
    [switch]$StockUpdateUsb,
    [switch]$HvStorage,
    [switch]$HvBackup,
    [switch]$SaveUpdate,
    [switch]$DspUpdateTrial,
    [switch]$DspFlashModel,
    [switch]$UpdateGdb,
    [ValidateSet('Normal','Mirror')][string]$HvBootProfile,
    [ValidatePattern('^[a-z0-9_]{8}$')][string]$ResumeUpdate,
    [switch]$ProjectionLink,
    [switch]$HydraCard,
    [switch]$HydraUart,
    [switch]$VirtualController,
    [switch]$DiscoveryCheck,
    [switch]$ServiceCheck,
    [switch]$TwoAclBuffers,
    [switch]$PromptCheck,
    [ValidateSet('decline','compare','compare-hfp','compare-iap','compare-capabilities')][string]$BenchHost,
    [switch]$PairedFirstRequest,
    [switch]$PairedProjection,
    [switch]$AutoVirtualPair,
    [ValidateSet('low','high')][string]$Mic2,
    [switch]$MediaCheck,
    [switch]$ReceiverLink,
    [switch]$ReceiverCheck,
    [switch]$PhonePortCheck,
    [ValidateSet('local','paired')][string]$PhoneLinkCheck,
    [switch]$ControllerCheck
)
$ErrorActionPreference = 'Stop'
if ($TestUsbMedia -or $StockUpdateUsb -or $UpdateGdb -or
        $HvStorage -or $HvBackup -or $HvBootProfile -or $SaveUpdate -or $ResumeUpdate -or
        $DspFlashModel -or $DspUpdateTrial) {
    throw 'The minimal handoff supports Home and projection profiles. Use the full development setup for USB and update experiments.'
}
if ($PairedProjection -and (!$ProjectionLink -or !$ReceiverLink -or !$ShowLinuxWindow -or
    !$VirtualController -or $BenchHost -ne 'compare-iap' -or $Mic2 -ne 'high' -or !$TwoAclBuffers -or
    $PairedFirstRequest -or $SettingsProbe -ne 'off' -or $ControllerCheck -or $ReceiverCheck -or
    $MediaCheck -or $DiscoveryCheck -or $ServiceCheck -or $PromptCheck -or $PhonePortCheck -or
    $PhoneLinkCheck -or $AirPathPlugin -or $AirPathSha256 -or $UsePrivateHdaProbe -or
    $UsePrivateHdaRirbProbe -or $UseCidCacheQemu -or $ExposeCidCacheViewer -or $CachePreflightOnly -or
    $ObserveCidServiceGate -or $ObserveCidSlm -or $TraceCidGpioValue -or $ObserveWindowRouterSpawn -or
    $ObserveVehicleBootGates -or $ObserveSlaveControllerGate)) {
    throw 'PairedProjection requires the visible ReceiverLink with VirtualController, compare-iap, Mic2 high, two ACL buffers and no other probes.'
}
if ($AutoVirtualPair -and (!$ProjectionLink -or !$ReceiverLink -or !$ShowLinuxWindow -or
    !$VirtualController -or $BenchHost -ne 'compare-iap' -or !$TwoAclBuffers)) {
    throw 'AutoVirtualPair requires a visible private compare-iap receiver with two virtual ACL buffers.'
}
if ($BenchHost -eq 'compare-capabilities' -and (!$ReceiverLink -or !$TwoAclBuffers -or
    $AirPathPlugin -or $AirPathSha256 -or
    $ObserveCidServiceGate -or $ObserveCidSlm -or $TraceCidGpioValue -or
    $ObserveWindowRouterSpawn -or $ObserveVehicleBootGates -or $ObserveSlaveControllerGate)) {
    throw 'Compare-capabilities requires a dedicated virtual ReceiverLink with two ACL buffers and no other probes.'
}
if ($PairedFirstRequest -and (!$ProjectionLink -or !$ReceiverLink -or !$ShowLinuxWindow -or
    !$VirtualController -or $BenchHost -ne 'compare-iap' -or !$TwoAclBuffers -or
    $SettingsProbe -ne 'off' -or $ControllerCheck -or $ReceiverCheck -or $MediaCheck -or
    $DiscoveryCheck -or $ServiceCheck -or $PromptCheck -or $PhonePortCheck -or $PhoneLinkCheck)) {
    throw 'PairedFirstRequest requires a visible ReceiverLink comparison with compare-iap and two ACL buffers.'
}
$rootDir = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ($rootDir -notmatch '^[Cc]:\\') { throw 'The paired launcher expects the GR86 workspace on C:.' }
if (($UseAplI2c -or $AirPathPlugin -or $AirPathSha256) -and
    ($EmmcMode -ne 'madt' -or !$IntegratedCid -or !$UseAplUart5abc -or !$PassiveStockObservation -or !$PersistentSerialRpc)) {
    throw 'The board extensions require the isolated A14 MADT pair with passive stock observation.'
}
if ($AirPathPlugin -or $AirPathSha256) {
    if (($AirPathPlugin -replace '\\','/') -cnotmatch '^tmp/qemu-air-path\.[A-Za-z0-9]{8}/libgr86-air-path\.so$' -or
        $AirPathSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Expected a staged, pinned QEMU AIR observer.' }
    $airObserver = Join-Path $rootDir $AirPathPlugin
    if ((Get-FileHash -LiteralPath $airObserver -Algorithm SHA256).Hash -ine $AirPathSha256) {
        throw 'A14 QEMU AIR observer hash mismatch.'
    }
}
if ($UseAplVtd -and (!$UseAplI2c -or !$WhpxLinux -or !$EarlyServiceObserver)) {
    throw 'The isolated VT-d board requires the paired I2C profile with WHPX Linux.'
}
if ($UseAplSpi -and (!$UseAplVtd -or $EmmcMode -ne 'madt')) {
    throw 'The isolated SPI board requires the paired VT-d MADT profile.'
}
if ($rootDir -notmatch '^[a-z]:\\[-A-Za-z0-9._\\]+$') {
    throw 'Use an Ubuntu-accessible workspace on a local drive without spaces.'
}
$wslRoot = '/mnt/' + $rootDir.Substring(0,1).ToLowerInvariant() + '/' + ($rootDir.Substring(3) -replace '\\','/')
& wsl.exe -d Ubuntu --exec test -f "$wslRoot/tools/graphics/prepare_stock_linux_pair_disks.sh"
if ($LASTEXITCODE -ne 0) { throw 'Use the default /mnt drive mapping inside Ubuntu.' }
$portablePath = Join-Path $rootDir 'tmp\a14-home\runtime.local.json'
$portable = Get-Content -LiteralPath $portablePath -Raw | ConvertFrom-Json
if ($portable.qnx -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid portable QNX runtime hash.' }
$diagnosticRelative = $DiagnosticRoot -replace '\\','/'
if ($diagnosticRelative -cnotmatch '^tmp/systemd-diag\.[A-Za-z0-9]{8}/root-diagnostic\.img$') {
    throw 'DiagnosticRoot must be a prepared GR86 tmp/systemd-diag.<id>/root-diagnostic.img.'
}
if ($FactoryPort -lt 1024 -or $FactoryPort -gt 65535) { throw 'Invalid factory port.' }
if ($DurationSec -lt 120 -or $DurationSec -gt 300) { throw 'DurationSec must be 120..300.' }
if (($UsePrivateHdaProbe -and $UsePrivateHdaRirbProbe) -or
    ($UsePrivateHdaProbe -and $UseEs1370BusProxyProbe) -or
    ($UsePrivateHdaRirbProbe -and $UseEs1370BusProxyProbe)) {
    throw 'Choose one paired QNX probe.'
}
if ($UseAplUart5aee -and -not $UseEs1370BusProxyProbe) {
    throw 'UseAplUart5aee requires UseEs1370BusProxyProbe.'
}
if ($UseAplUart5ac0 -and (-not $UseAplUart5aee -or -not $IntegratedCid)) {
    throw 'UseAplUart5ac0 requires integrated CID and the pinned 5aee UART.'
}
if ($UseAplUart5abc -and (-not $UseAplUart5ac0 -or -not $PersistentSerialRpc -or $UseCidCacheQemu)) {
    throw 'UseAplUart5abc requires the persistent dual-UART baseline without the CID cache.'
}
if ($PassiveStockObservation -and (-not $IntegratedCid -or -not $UseAplUart5aee)) {
    throw 'PassiveStockObservation requires the integrated CID and 5aee UART pair.'
}
if ($PersistentSerialRpc -and -not $PassiveStockObservation) {
    throw 'PersistentSerialRpc requires PassiveStockObservation.'
}
if ($AcknowledgeColdBoot -and -not $ModelColdBoot) { throw 'AcknowledgeColdBoot needs ModelColdBoot.' }
if ($ModelAccessoryPower -and -not $AcknowledgeColdBoot) { throw 'ModelAccessoryPower needs AcknowledgeColdBoot.' }
if ($ModelUartRtc -and (!$ModelColdBoot -or !$WhpxLinux)) { throw 'The virtual RTC needs the isolated WHPX cold-start peer.' }
if ($ModelPanel -and (!$ModelAccessoryPower -or !$WhpxLinux -or !$PersistentSerialRpc -or !$IntegratedCid)) {
    throw 'The virtual panel needs the isolated powered WHPX pair.'
}
if ($TracePowerReads -and (-not $ObservePowerUart -or -not $UseAplUart5ac0 -or $UseCidCacheQemu)) {
    throw 'TracePowerReads requires a pinned two- or three-UART private build.'
}
if ($EmmcMode -ne 'stock' -and (-not $TracePowerReads -or -not $UseAplUart5abc -or -not $RamQnxInputs)) {
    throw 'eMMC measurement requires the isolated three-UART profile with RAM copies.'
}
if (($SingleThreadTcg -or $UsePitClock) -and -not $ObservePowerUart) {
    throw 'QNX clock experiments are scoped to the isolated stock-boot bench.'
}
if ($ObserveLinuxHome -and (-not $PassiveStockObservation -or $ExposeCidCacheViewer)) {
    throw 'ObserveLinuxHome requires the isolated paired stock observation.'
}
if ($ShowLinuxWindow -and -not $WhpxLinux) { throw 'The native Windows display requires WhpxLinux.' }
if ($DrmCpu -ne 'default' -and (!$WhpxLinux -or $LinuxCpus -ne 3)) {
    throw 'The A14 early DRM CPU parameter requires the three-vCPU WHPX pair.'
}
if (!$WhpxLinux -and ($LinuxCpus -ne 2 -or $LinuxClock -ne 'default')) {
    throw 'The Linux CPU and clock comparisons are specific to the WHPX launcher.'
}
if ($UseUnixLink -and (!$WhpxLinux -or !$StartLinuxOnHostReady)) {
    throw 'The Unix link uses the isolated WHPX relay and QNX device readiness.'
}
if ($SettingsProbe -ne 'off' -and (!$WhpxLinux -or $ShowLinuxWindow -or !$EarlyServiceObserver)) {
    throw 'Settings replay requires a headless WHPX pair with service observation.'
}
if ($SettingsProbe -eq 'minute' -and !$AirPathPlugin) {
    throw 'The first minute change requires the A14 time-manager observer.'
}
if ($WhpxLinux -and (-not $ObserveLinuxHome -or -not $AirBase -or -not $PersistentSerialRpc -or -not $UseStockAirTransmitter)) {
    throw 'WhpxLinux requires the isolated paired display, a verified transmitter base and serial control.'
}
if (($QuietVmvga -or $RamQnxInputs) -and (-not $PassiveStockObservation -or -not $IntegratedCid -or $UseCidCacheQemu -or -not $PersistentSerialRpc)) {
    throw 'QuietVmvga and RamQnxInputs require the isolated paired stock session.'
}
if ($RamFactoryTap -and (!$RamQnxInputs -or !$PassiveStockObservation)) {
    throw 'RamFactoryTap requires RamQnxInputs and PassiveStockObservation.'
}
if (($TestUsbMedia -or $ProjectionLink -or $LinuxMemoryMiB -ne 1024) -and !$WhpxLinux) {
    throw 'Virtual USB, projection and RAM profiles require the paired WHPX Linux guest.'
}
if ($VirtualController -and !$HydraUart) { throw 'VirtualController needs the virtual UART.' }
if ($MediaCheck -and !$ControllerCheck) { throw 'MediaCheck requires ControllerCheck.' }
if ($ReceiverLink -and (!$ProjectionLink -or $ControllerCheck -or $MediaCheck)) {
    throw 'ReceiverLink needs its own monitored projection link.'
}
if ($PhoneLinkCheck -and (!$ReceiverLink -or !$VirtualController -or $ShowLinuxWindow -or
    $PhonePortCheck -or $DiscoveryCheck -or $ServiceCheck -or $PromptCheck -or $BenchHost -or
    ($PhoneLinkCheck -eq 'paired' -and $ReceiverCheck))) {
    throw 'Invalid paired link configuration. Use a dedicated headless virtual controller.'
}
if ($PhonePortCheck -and (!$ReceiverCheck -or !$VirtualController -or $DiscoveryCheck -or $BenchHost)) {
    throw 'PhonePortCheck needs a dedicated virtual controller and receiver check.'
}
if ($ReceiverCheck -and (!$ReceiverLink -or $ShowLinuxWindow)) {
    throw 'ReceiverCheck needs a separate headless receiver link.'
}
$manualCompare = $BenchHost -in @('compare','compare-hfp','compare-iap','compare-capabilities')
if ($BenchHost -and (!$VirtualController -or $DiscoveryCheck -or $SettingsProbe -ne 'off' -or
    ($BenchHost -eq 'decline' -and ($ShowLinuxWindow -or !$ControllerCheck)) -or
    ($manualCompare -and (!$ShowLinuxWindow -or $ControllerCheck)))) {
    throw 'BenchHost needs its own private interactive or headless pair.'
}
if ($ServiceCheck -and !$DiscoveryCheck) { throw 'ServiceCheck needs a private discovery check.' }
if ($TwoAclBuffers -and !$ServiceCheck -and !$manualCompare) {
    throw 'TwoAclBuffers is only supported on a private controller pair.'
}
if ($PromptCheck -and (!$DiscoveryCheck -or $ServiceCheck -or !$ControllerCheck)) {
    throw 'PromptCheck needs isolated discovery and controller fixtures without ServiceCheck.'
}
if ($DiscoveryCheck -and (!$VirtualController -or $ShowLinuxWindow)) {
    throw 'DiscoveryCheck needs a headless virtual controller.'
}
if ($HydraUart -and !$HydraCard) { throw 'HydraUart needs the virtual card.' }
if ($Mic2 -and !$HydraCard) { throw 'Mic2 needs the virtual card.' }
if ($HydraCard -and !$ProjectionLink) { throw 'HydraCard requires the isolated projection controller.' }
if ($ControllerCheck -and (!$ProjectionLink -or $ShowLinuxWindow)) {
    throw 'ControllerCheck requires an isolated, headless projection link.'
}
if ($ModelColdBoot -and (-not $ObservePowerUart -or -not $EarlyServiceObserver)) {
    throw 'ModelColdBoot requires ObservePowerUart and EarlyServiceObserver.'
}
if ($ObservePowerUart -and (-not $PersistentSerialRpc -or -not $UseAplUart5aee -or $ExposeCidCacheViewer)) {
    throw 'ObservePowerUart requires the isolated persistent A14 pair and its 5aee device.'
}
if ($PersistentSerialRpc -and ($SessionSec -lt 60 -or $SessionSec -gt 3600)) {
    throw 'SessionSec must be 60..3600.'
}
if ($EarlyServiceObserver -and -not $PassiveStockObservation) {
    throw 'EarlyServiceObserver requires PassiveStockObservation.'
}
if ($IntegratedCid) {
    if (-not $UseEs1370BusProxyProbe) {
        throw 'IntegratedCid requires Es1370BusProxy and a pinned CID QEMU binary.'
    }
    if ($CidHelperPath -eq '' -or $CidHelperSha256 -cnotmatch '^[0-9a-fA-F]{64}$' -or
        $CidScreenConf -cnotmatch '^[A-Za-z0-9._-]+\.conf$') {
        throw 'IntegratedCid requires a copied helper path, its SHA256, and a Screen config basename.'
    }
} elseif ($CidHelperPath -ne '' -or $CidHelperSha256 -ne '' -or $CidScreenConf -ne '') {
    throw 'CID helper inputs require IntegratedCid.'
}
if ($UseCidCacheQemu -and -not $IntegratedCid) {
    throw 'UseCidCacheQemu requires IntegratedCid.'
}
if ($ExposeCidCacheViewer -and -not $UseCidCacheQemu) {
    throw 'ExposeCidCacheViewer requires UseCidCacheQemu.'
}
if ($CidCacheViewerPort -lt 1024 -or $CidCacheViewerPort -gt 65535) {
    throw 'CidCacheViewerPort must be 1024..65535.'
}
if ($CachePreflightOnly -and -not $UseCidCacheQemu) {
    throw 'CachePreflightOnly requires UseCidCacheQemu.'
}
if ($UseStockAirTransmitter -and -not $IntegratedCid) {
    throw 'UseStockAirTransmitter requires IntegratedCid and a dual-display helper.'
}
if ($ObserveWindowRouterSpawn -and (-not $IntegratedCid -or -not $UseStockAirTransmitter)) {
    throw 'ObserveWindowRouterSpawn requires IntegratedCid and UseStockAirTransmitter.'
}
if ($ObserveVehicleBootGates -and -not $UseEs1370BusProxyProbe) {
    throw 'ObserveVehicleBootGates requires the ES1370 BusProxy QNX probe.'
}
if ($ObserveSlaveControllerGate -and (-not $IntegratedCid -or -not $UseEs1370BusProxyProbe)) {
    throw 'ObserveSlaveControllerGate requires an integrated held ES1370 pair.'
}
if ($ObserveCidServiceGate -and (-not $UseEs1370BusProxyProbe -or $IntegratedCid -or $UseAplUart5aee)) {
    throw 'ObserveCidServiceGate requires meter-only Es1370BusProxy without IntegratedCid or UART.'
}
if ($TraceCidGpioValue -and -not $ObserveCidServiceGate) {
    throw 'TraceCidGpioValue requires ObserveCidServiceGate.'
}
if ($ObserveCidSlm -and -not $ObserveCidServiceGate) {
    throw 'ObserveCidSlm requires ObserveCidServiceGate.'
}
if ($ExposeCidCacheViewer) {
    $viewerPortProbe = [System.Net.Sockets.TcpListener]::new(
        [System.Net.IPAddress]::Loopback, $CidCacheViewerPort)
    try {
        $viewerPortProbe.Start()
    } catch {
        throw "CID cache viewer port $CidCacheViewerPort is unavailable on 127.0.0.1."
    } finally {
        $viewerPortProbe.Stop()
    }
}
if ($CachePreflightOnly) {
    $cacheQemu = Join-Path $rootDir 'tmp\qemu-vmvga-composite-build\qemu-system-x86_64'
    $cacheExpected = '9f1ad0d08a17111e0cfecc1bafff357e3557c5fdfce75a41493c882e59dc1c55'
    $helperFull = [System.IO.Path]::GetFullPath((Join-Path $rootDir $CidHelperPath))
    $tmpPrefix = [System.IO.Path]::GetFullPath((Join-Path $rootDir 'tmp')) + '\'
    $diagnosticFull = [System.IO.Path]::GetFullPath((Join-Path $rootDir $diagnosticRelative))
    if (-not $helperFull.StartsWith($tmpPrefix,[System.StringComparison]::OrdinalIgnoreCase) -or
        [System.IO.Path]::GetExtension($helperFull) -ne '.img') {
        throw 'CID helper must be a copied .img under GR86/tmp.'
    }
    foreach ($path in @($cacheQemu,$helperFull,$diagnosticFull)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Missing cache preflight input: $path"
        }
    }
    if ((Get-FileHash -LiteralPath $cacheQemu -Algorithm SHA256).Hash.ToLowerInvariant() -ne $cacheExpected) {
        throw 'CID cache QEMU hash mismatch.'
    }
    if ((Get-FileHash -LiteralPath $helperFull -Algorithm SHA256).Hash.ToLowerInvariant() -ne
        $CidHelperSha256.ToLowerInvariant()) {
        throw 'CID cache helper hash mismatch.'
    }
    Write-Output "GR86_CID_CACHE_PREFLIGHT=1 qemu_sha256=$cacheExpected helper_sha256=$($CidHelperSha256.ToLowerInvariant())"
    $viewBind = if ($ExposeCidCacheViewer) { '0.0.0.0' } else { '127.0.0.1' }
    Write-Output "GR86_CID_CACHE_VIEW=vnc=${viewBind}:0,display=gr86paired,head=1"
    if ($ExposeCidCacheViewer) {
        Write-Output "GR86_CID_CACHE_VIEWER=vnc://127.0.0.1:$CidCacheViewerPort"
    }
    Write-Output 'GR86_CID_CACHE_GUEST_START=0'
    return
}
$diagnosticDirRelative = $diagnosticRelative.Substring(0, $diagnosticRelative.LastIndexOf('/'))
$diagnosticDir = Join-Path $rootDir ($diagnosticDirRelative -replace '/','\')
$prep = "$wslRoot/tools/graphics/prepare_stock_linux_pair_disks.sh"
$prepArgs = @('--diagnostic-root', $diagnosticRelative)
if ($UseStockAirTransmitter) { $prepArgs += '--air-transmitter' }
if ($AirBase -or $AirBaseSha256) {
    $airRel = $AirBase -replace '\\','/'
    if (-not $UseStockAirTransmitter -or
        $airRel -cnotmatch '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' -or
        $AirBaseSha256 -cnotmatch '^[a-fA-F0-9]{64}$') {
        throw 'Reusing a transmitter base requires the transmitter switch, a paired scratch base and its SHA256.'
    }
    $airPath = Join-Path $rootDir $airRel
    foreach ($item in @($airPath,(Split-Path -Parent $airPath))) {
        if ((Get-Item -LiteralPath $item).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Refusing a linked transmitter base.'
        }
    }
    if ((Get-FileHash -LiteralPath $airPath -Algorithm SHA256).Hash -ne $AirBaseSha256) {
        throw 'Transmitter base hash mismatch.'
    }
    $prepArgs += @('--air-base', $airRel)
}
$prepOutput = & wsl.exe -d Ubuntu -u root --exec sh $prep @prepArgs
if ($LASTEXITCODE -ne 0) { throw 'Linux disposable disk preparation failed.' }
$preparedLine = @($prepOutput | Where-Object { $_ -like 'GR86_LINUX_PAIR_DISKS=*' })
if ($preparedLine.Count -ne 1) { throw 'Linux disk preparation did not report one output directory.' }
$linuxDisksWsl = $preparedLine[0].Substring('GR86_LINUX_PAIR_DISKS='.Length)
if ($linuxDisksWsl -cnotmatch ('^' + [regex]::Escape($wslRoot) + '/tmp/stock-linux-pair\.[A-Za-z0-9]{8}$')) {
    throw 'Linux disk output escaped the GR86 workspace.'
}
$linuxDisks = Join-Path $rootDir ('tmp\' + [System.IO.Path]::GetFileName($linuxDisksWsl))
Write-Output "GR86_DUALPAIR_LINUX_DISKS=$linuxDisksWsl"
$provenQemu = Join-Path $rootDir 'tmp\qemu-vmvga-emmc-runtime\qemu-system-x86_64.proven-before-rgbprobe'
$roms = Join-Path $rootDir 'tmp\qemu-vmvga-emmc-src\qemu-lf\pc-bios'
$libDir = Join-Path $rootDir 'tmp\qemu-vmvga-emmc-runtime'
$dxvkDir = Join-Path $rootDir 'tmp\vmvga-runtime-20261217\dxvk\usr\lib'
$qnxProbe = Join-Path $rootDir 'tools\graphics\probe_qnx_vmvga_emmc_stockpair.py'
$supervisor = Join-Path $rootDir 'tools\graphics\probe_qnx_vmvga_emmc_dualpair.py'
$fhi = Join-Path $rootDir 'tmp\graphics-qnx-fhi-sd-raw.ifs'
$qnxRoot = Join-Path $rootDir 'tmp\a14\QNX_rfs.img'
$helper = Join-Path $rootDir 'tmp\qnx-stockpair-vmvga-helper-v15.img'
$expectedQemuHash = 'a36c3d08c34f8a87c714bcc6c5459a1439009f246b998f491bcd459b05c55c34'
if ($UsePrivateHdaProbe) {
    $provenQemu = Join-Path $rootDir 'tmp\qemu-hda-compile\qemu-system-x86_64-hda-reset'
    $qnxProbe = Join-Path $rootDir 'tools\graphics\probe_qnx_vmvga_emmc_hda.py'
    $helper = Join-Path $rootDir 'tmp\qnx-stockpair-vmvga-helper-v17-hda.img'
    $expectedQemuHash = 'e9e4d6824902191944feea8657bab02aa4b85719359b3a99756d7959b7616a9a'
}
if ($UsePrivateHdaRirbProbe) {
    $provenQemu = Join-Path $rootDir 'tmp\qemu-hda-compile\qemu-system-x86_64-hda-rirb'
    $qnxProbe = Join-Path $rootDir 'tools\graphics\probe_qnx_vmvga_emmc_hda_rirb.py'
    $helper = Join-Path $rootDir 'tmp\qnx-stockpair-vmvga-helper-v18-busproxy.img'
    $expectedQemuHash = '54599cfe284ac80c17a099624c4a2e4bd3147688170906cbb10c3d3cfee1ff43'
}
if ($UseEs1370BusProxyProbe) {
    $qnxProbe = Join-Path $rootDir 'tools\graphics\probe_qnx_vmvga_emmc_es1370_busproxy.py'
    $helper = Join-Path $rootDir 'tmp\qnx-stockpair-vmvga-helper-v19-es1370-busproxy.img'
}
if ($PersistentSerialRpc) {
    $qnxProbe = Join-Path $rootDir 'tools\graphics\probe_qnx_vmvga_emmc_es1370_busproxy_persistent.py'
}
if ($UseAplUart5aee) {
    $provenQemu = Join-Path $rootDir 'tmp\qemu-apl-uart-compile\qemu-system-x86_64-apl-uart'
    $expectedQemuHash = 'eaae12d247a13687fb075055d3ff7aecdd8ff929510ee13332c6c6ff355c5079'
}
if ($IntegratedCid) {
    $cidHelperFull = [System.IO.Path]::GetFullPath((Join-Path $rootDir $CidHelperPath))
    $cidTmpPrefix = [System.IO.Path]::GetFullPath((Join-Path $rootDir 'tmp')) + '\'
    if (-not $cidHelperFull.StartsWith($cidTmpPrefix,[System.StringComparison]::OrdinalIgnoreCase) -or
        [System.IO.Path]::GetExtension($cidHelperFull) -ne '.img') {
        throw 'CID helper must be a copied .img under GR86/tmp.'
    }
    $helper = $cidHelperFull
    $provenQemu = Join-Path $rootDir 'tmp\qemu-vmvga-busmaster-v2-20261217\qemu-system-x86_64'
    $expectedQemuHash = 'bd5fc2041524006c88975cf2bcfe32b3aae802aab770370fa637c6409613eb56'
    if ($UseCidCacheQemu) {
        $provenQemu = Join-Path $rootDir 'tmp\qemu-vmvga-composite-build\qemu-system-x86_64'
        $expectedQemuHash = '9f1ad0d08a17111e0cfecc1bafff357e3557c5fdfce75a41493c882e59dc1c55'
    }
    if ($UseAplUart5aee) {
        $provenQemu = Join-Path $rootDir 'tmp\qemu-vmvga-uart-combined\qemu-system-x86_64-vmvga-uart5aee'
        $expectedQemuHash = '89ed1fe95b8bad7e6509203ae88b12fdf554f61f63afadb78cf239763486bb3b'
    }
    if ($UseAplUart5ac0) {
        $provenQemu = Join-Path $rootDir 'tmp\qemu-apl-uart-5ac0-20261217\build\qemu-system-x86_64-vmvga-uart5aee-5ac0'
        $expectedQemuHash = '5487ce3b5fe031192801121d2401610c8df7881944fbab016e7cbd261c7de8fd'
    }
    if ($UseAplUart5abc) {
        $provenQemu = Join-Path $rootDir 'tmp\apl-serial3-tx\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx'
        $expectedQemuHash = 'c72ee7dbb471f5f237a77c82aaed8e313fc61d3130f021b0dc0d079fd1942984'
    }
    if ($EmmcMode -eq 'madt') {
        $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\madt\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq-madt'
        $expectedQemuHash = '997db9dd74457a503b6e3194d8e6c0dd49f3a70f90a57a4401294651ea318ba3'
        if ($UseAplVtd) {
            $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\pc-vtd\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq-madt-pc-vtd'
            $expectedQemuHash = 'e6511a7092a5347c43d00c50de066d69641cb2e800149e92fd0c8e4307b25ae5'
            if ($UseAplSpi) {
                $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\pc-vtd-spi\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq-madt-pc-vtd-spi'
                $expectedQemuHash = $portable.qnx
            }
        }
    } elseif ($EmmcMode -eq 'irq') {
        $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\irq\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq'
        $expectedQemuHash = '97c73fbf58956b89ed4a253623a372b30b6c9a57bad017a51583fd1e2a6c04c1'
    } elseif ($EmmcMode -eq 'handshake') {
        $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\handshake\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake'
        $expectedQemuHash = 'f5e8a22257529674b128c421fba11bdeefd8e166dd268b4213ec7c1aa8481d25'
    } elseif ($EmmcMode -eq 'classified') {
        $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\classified\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified'
        $expectedQemuHash = 'fa914d899aed739f0ac27e08b3c7b14b64be154b7129fa5f80f7412216a50516'
    } elseif ($EmmcMode -eq 'batch') {
        $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch'
        $expectedQemuHash = '1c33b53afb82ec4a930ab221ab7019b431fe488453d6f1c48c2c45ecb0a0af81'
    } elseif ($EmmcMode -eq 'counts') {
        $provenQemu = Join-Path $rootDir 'tmp\gr86-emmc-batch\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-counts'
        $expectedQemuHash = 'b441c4eed311a9b8b1f9ed77c89949c0203388579e162beb12c7ef99e7bca094'
    } elseif ($TracePowerReads -and $UseAplUart5abc) {
        $provenQemu = Join-Path $rootDir 'tmp\apl-serial-power\three-uart\qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback'
        $expectedQemuHash = '5c92f9878006bfb84d1a6934e6ca66b8b3aa847e6ad82630c5962a12b2eb5239'
    } elseif ($TracePowerReads) {
        $provenQemu = Join-Path $rootDir 'tmp\apl-serial-power\qemu-system-x86_64-vmvga-uart5aee-5ac0-readback'
        $expectedQemuHash = 'adffa32b77fef6b2de39405c34135b8d623e67a8d920c9cbb7968d7d866c8d8c'
    }
}
if ($ObserveCidServiceGate) {
    $provenQemu = Join-Path $rootDir 'tmp\qemu-vmvga-busmaster-v2-20261217\qemu-system-x86_64'
    $expectedQemuHash = 'bd5fc2041524006c88975cf2bcfe32b3aae802aab770370fa637c6409613eb56'
}
if ($ObserveCidSlm) {
    $helper = Join-Path $rootDir 'tmp\qnx-stockpair-vmvga-helper-v20-serialrpc.img'
    $expectedCidSlmHelperHash = '5902954966f460c0445f2be0e06ba268062081fa094d3b142dfa881fd56757e3'
}
if ($TraceCidGpioValue) {
    $provenQemu = Join-Path $rootDir 'tmp\qemu-apl-gpio-passive-build\qemu-system-x86_64'
    $expectedQemuHash = '0afa0f47c932810342d194086de2411a0cbbf4561df33cfeadeaad4f035446b8'
}
$hostIfs = Join-Path $rootDir 'tmp\a14\hv-ifs.img'
$linuxKernel = Join-Path $rootDir 'tmp\gr86-kernel'
if (!$CardCopy) { throw 'Supply the pinned local synthetic card through start_a14_home.ps1.' }
$card = (Resolve-Path -LiteralPath $CardCopy).Path
$out = Join-Path $rootDir 'tmp\qnx-linux-vmvga-runs'
foreach ($path in @($provenQemu,$roms,$libDir,$dxvkDir,$qnxProbe,$supervisor,$fhi,
                   $qnxRoot,$helper,$hostIfs,$linuxKernel,$card,$diagnosticDir,$linuxDisks)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing paired-run input: $path" }
}
$provenHash = (Get-FileHash -LiteralPath $provenQemu -Algorithm SHA256).Hash.ToLowerInvariant()
if ($provenHash -ne $expectedQemuHash) {
    throw 'QEMU executable hash mismatch.'
}
if ($DspFlashModel) {
    if ((!$DspUpdateTrial -and (!$SaveUpdate -or !$ResumeUpdate)) -or
        !$UseAplI2c -or !$UseAplSpi -or !$StockUpdateUsb -or
        !$IntegratedCid -or $ExposeCidCacheViewer -or $ShowLinuxWindow) {
        throw 'DSP flash model requires the isolated A14 USB trial with the APL board.'
    }
    $dspHost = Get-Content -Raw -LiteralPath (Join-Path $rootDir 'tmp\a14-home\dsp-host.json') | ConvertFrom-Json
    if ($dspHost.target -cne 'a14-audio-flash' -or $dspHost.base -cne $provenHash -or
        $dspHost.file -cnotmatch '^tmp/qemu-dsp\.[a-f0-9]{8}/qemu-system-x86_64$' -or
        $dspHost.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $dspHost.sha256 -ceq $provenHash) {
        throw 'The DSP model must be built for this exact QEMU release.'
    }
    $provenQemu = Join-Path $rootDir $dspHost.file
    foreach ($part in @($provenQemu,(Split-Path -Parent $provenQemu))) {
        if ((Get-Item -LiteralPath $part).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Expected direct local DSP files.'
        }
    }
    if ((Get-FileHash -LiteralPath $provenQemu -Algorithm SHA256).Hash -ine $dspHost.sha256) {
        throw 'DSP model binary hash mismatch.'
    }
}
if ($IntegratedCid) {
    $cidHelperHash = (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($cidHelperHash -ne $CidHelperSha256.ToLowerInvariant()) {
        throw 'CID helper hash mismatch.'
    }
}
if ($ObserveCidSlm) {
    if ((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -ne
        $expectedCidSlmHelperHash) { throw 'CID SLM helper hash mismatch.' }
}
New-Item -ItemType Directory -Force -Path $out | Out-Null
$controlDir = $null
if ($PersistentSerialRpc) {
    $controlDir = Join-Path $rootDir ('tmp\qnx-serial-rpc.' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $controlDir | Out-Null
    Write-Output "GR86_SERIAL_RPC_CONTROL_DIR=$controlDir"
}
if ($CardCopy) {
    $cardCopy = (Resolve-Path -LiteralPath $CardCopy).Path
    $prefix = [System.IO.Path]::GetFullPath((Join-Path $rootDir 'tmp\qnx-linux-vmvga-runs')) + '\'
    if (-not $cardCopy.StartsWith($prefix,[System.StringComparison]::OrdinalIgnoreCase) -or
        [System.IO.Path]::GetFileName($cardCopy) -ne 'card.img') {
        throw 'CardCopy must be a diagnostic card copy under qnx-linux-vmvga-runs.'
    }
} else {
    $inputDir = Join-Path $out ('input-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $inputDir | Out-Null
    $cardCopy = Join-Path $inputDir 'card.img'
    Copy-Item -LiteralPath $card -Destination $cardCopy
}
$mounts = @(
    "type=bind,source=$provenQemu,target=/opt/qemu-proven,readonly"
    "type=bind,source=$roms,target=/opt/roms,readonly"
    "type=bind,source=$libDir,target=/opt/gr86lib,readonly"
    "type=bind,source=$dxvkDir,target=/opt/dxvk,readonly"
    "type=bind,source=$qnxProbe,target=/opt/qnx-probe.py,readonly"
    "type=bind,source=$supervisor,target=/opt/dualpair.py,readonly"
    "type=bind,source=$fhi,target=/opt/data/fhi.ifs,readonly"
    "type=bind,source=$qnxRoot,target=/opt/data/QNX_rfs.img,readonly"
    "type=bind,source=$helper,target=/opt/data/helper.img,readonly"
    "type=bind,source=$hostIfs,target=/opt/data/hv-ifs.img,readonly"
    "type=bind,source=$linuxKernel,target=/opt/data/linux-kernel,readonly"
    "type=bind,source=$cardCopy,target=/opt/data/card.img,readonly"
    "type=bind,source=$diagnosticDir,target=$wslRoot/$diagnosticDirRelative,readonly"
    "type=bind,source=$linuxDisks,target=$linuxDisksWsl"
    "type=bind,source=$out,target=/opt/out"
)
if ($PersistentSerialRpc) { $mounts += "type=bind,source=$controlDir,target=/opt/control" }
if ($UseAplI2c) {
    $i2cModule = Join-Path $PSScriptRoot 'stock_boot_adapter\qemu_apl_i2c.py'
    $mounts += "type=bind,source=$i2cModule,target=/opt/stock_boot_adapter/qemu_apl_i2c.py,readonly"
}
if ($AirPathPlugin) {
    $mounts += "type=bind,source=$airObserver,target=/opt/libgr86-air-path.so,readonly"
}
if ($ObservePowerUart) {
    $uartModules = @('qemu_uartmid.py','uartmid_peer.py')
    if ($ModelUartRtc) { $uartModules += 'uartmid_clock.py' }
    if ($ModelPanel) { $uartModules += 'qemu_panel.py' }
    foreach ($name in $uartModules) {
        $module = Join-Path $PSScriptRoot "stock_boot_adapter\$name"
        $mounts += "type=bind,source=$module,target=/opt/stock_boot_adapter/$name,readonly"
    }
}
if ($AirBase) {
    $mounts += "type=bind,source=$airPath,target=$wslRoot/$airRel,readonly"
    Write-Output "GR86_DUALPAIR_AIR_BASE_SHA256=$AirBaseSha256"
}
$dockerArgs = @('run','--rm','--network',$(if ($ExposeCidCacheViewer) { 'bridge' } else { 'none' }))
if ($DspFlashModel) { $dockerArgs += @('--env',"GR86_A14_DSP_SHA256=$($dspHost.sha256)") }
if ($ExposeCidCacheViewer) {
    $dockerArgs += @('--publish',"127.0.0.1:${CidCacheViewerPort}:5900")
}
if ($HvBootProfile -and !$HvStorage) { throw 'HvBootProfile requires HvStorage.' }
if ($HvBackup -and !$HvBootProfile) { throw 'HvBackup requires HvBootProfile.' }
if ($SaveUpdate -and (!$HvBackup -or !$AirPathPlugin -or $UpdateGdb -or !$PassiveStockObservation -or
        $ExposeCidCacheViewer -or !$RamQnxInputs -or !$WhpxLinux -or !$StockUpdateUsb)) {
    throw 'SaveUpdate is only for the isolated A14 USB pair with an expanded RAM card.'
}
if ($DspUpdateTrial -and (!$ResumeUpdate -or !$HvBackup -or $UpdateGdb)) {
    throw 'DSP lab trial requires the restored isolated pair without a debugger.'
}
if (($HvStorage -or $UpdateGdb) -and (!$StockUpdateUsb -or $ShowLinuxWindow -or $VirtualController -or $PairedProjection -or
        $PhonePortCheck -or $PhoneLinkCheck -or $PairedFirstRequest -or $ReceiverLink)) {
    throw 'The HV lab requires a headless stock USB run without a phone or controller.'
}
if ($UpdateGdb) {
    if (!$AirPathPlugin -or $ExposeCidCacheViewer -or !$PassiveStockObservation -or !$RamQnxInputs) {
        throw 'UpdateGdb needs the private RAM pair with tracepoints and no published ports.'
    }
    $bridge = Join-Path $PSScriptRoot 'stock_boot_adapter\hv_debug_socket.py'
    $mounts += "type=bind,source=$bridge,target=/opt/hv_debug_socket.py,readonly"
    $dockerArgs += @('--label','gr86.a14.update-gdb=1')
}
if ($StockUpdateUsb) {
    if (!$RamQnxInputs -or !$WhpxLinux -or !$TestUsbMedia -or !$IntegratedCid) {
        throw 'StockUpdateUsb requires the isolated paired WHPX USB profile.'
    }
    if ($ResumeUpdate -or $SaveUpdate) {
        $restart = Join-Path $PSScriptRoot 'a14_update_restart.py'
        $mounts += "type=bind,source=$restart,target=/opt/a14_update_restart.py,readonly"
    }
    if ($SaveUpdate) {
        $checkpoint = Join-Path $PSScriptRoot 'a14_update_checkpoint.py'
        $mounts += "type=bind,source=$checkpoint,target=/opt/a14_update_checkpoint.py,readonly"
        $dockerArgs += @('--env','GR86_A14_SAVE_UPDATE=1')
    }
    if ($ResumeUpdate) {
        if (!$HvBootProfile -or !$AirPathPlugin -or $ExposeCidCacheViewer -or
                $ResumeUpdate -cnotmatch '^[a-z0-9_]{8}$') {
            throw 'ResumeUpdate requires a valid local checkpoint and isolated HV boot.'
        }
        $delta = Join-Path $rootDir "tmp\a14-saved-update.$ResumeUpdate\qnx.delta"
        $savedDsp = Join-Path $rootDir "tmp\a14-saved-update.$ResumeUpdate\dsp-flash.img"
        if (Test-Path -LiteralPath $savedDsp) {
            if (!$DspFlashModel -or !$SaveUpdate) { throw 'The saved DSP needs DspFlashModel with SaveUpdate.' }
            $mounts += "type=bind,source=$savedDsp,target=/opt/data/restart-dsp.img,readonly"
        } elseif ($DspFlashModel -and !$DspUpdateTrial) {
            throw 'A DSP readback run needs a checkpoint with a programmed device.'
        }
        $newSet = [System.IO.Path]::GetFileName($linuxDisksWsl)
        $deltaHash = & py -3.12 -B $restart $ResumeUpdate $newSet --stage
        if ($LASTEXITCODE -ne 0 -or $deltaHash -isnot [string] -or $deltaHash -cnotmatch '^[0-9a-f]{64}$') {
            throw 'Could not stage the closed A14 emulator disks.'
        }
        $mounts += "type=bind,source=$delta,target=/opt/data/restart.delta,readonly"
        Write-Output 'GR86_RESTART_LINUX_DISKS=data,pdm verified=1'
    }
    $updateCardModule = Join-Path $PSScriptRoot 'prepare_qnx_update_card.py'
    $mounts += "type=bind,source=$updateCardModule,target=/opt/prepare_qnx_update_card.py,readonly"
    if ($HvStorage) {
        $baseCardModule = Join-Path $PSScriptRoot 'prepare_qnx_base_card.py'
        $mounts += "type=bind,source=$baseCardModule,target=/opt/prepare_qnx_base_card.py,readonly"
        if ($HvBootProfile) {
            $bootModule = Join-Path $PSScriptRoot 'prepare_qnx_hv_config.py'
            $catalog = Join-Path $rootDir 'tools\qnx_catalog.py'
            $mounts += "type=bind,source=$catalog,target=/opt/qnx_catalog.py,readonly"
            $mounts += "type=bind,source=$bootModule,target=/opt/prepare_qnx_hv_config.py,readonly"
            $manifest = Join-Path $rootDir 'images\inputs.json'
            if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) {
                $manifest = Join-Path $PSScriptRoot 'portable\images\inputs.json'
            }
            $mounts += "type=bind,source=$manifest,target=/opt/data/inputs.json,readonly"
            $bootNames = @('bzImage', 'bzImage.sign')
            foreach ($n in 1..6) { $bootNames += @("linux.config_$n", "linux.config_$n.sign") }
            foreach ($file in $bootNames) {
                $staged = if ($file -eq 'bzImage') { 'tmp\gr86-kernel' } else { "tmp\a14\NAVIHVOS_$file.bin" }
                $local = Join-Path $rootDir $staged
                if (!(Test-Path -LiteralPath $local -PathType Leaf) -or
                    ((Get-Item -LiteralPath $local).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw "Missing regular A14 boot input $file"
                }
                $mounts += "type=bind,source=$local,target=/opt/data/hv-boot/$file,readonly"
            }
        }
    }
    foreach ($bank in 1,2) {
        $selector = Join-Path $rootDir "tmp\a14\NAVIHVOS_mount_qnxrootfs_$bank.sh.bin"
        if (!(Test-Path -LiteralPath $selector -PathType Leaf)) { throw "Missing A14 selector $bank" }
        $mounts += "type=bind,source=$selector,target=/opt/data/selector$bank.bin,readonly"
    }
}
foreach ($mount in $mounts) { $dockerArgs += @('--mount',$mount) }
if ($RamQnxInputs) {
    $ramSize = if ($StockUpdateUsb) { '5g' } else { '2g' }
    $dockerArgs += @('--tmpfs',"/run/gr86-qnx:rw,nosuid,nodev,noexec,size=$ramSize")
    $dockerArgs += @('--tmpfs','/run/gr86-overlay:rw,nosuid,nodev,noexec,size=1200m')
}
if ($RamFactoryTap) {
    $dockerArgs += @('--tmpfs','/run/gr86-factory-tap:rw,nosuid,nodev,noexec,size=64m,mode=0700')
}
$dockerArgs += @(
    '--env',"GR86_QNX_BUILD_SHA256=$($portable.qnx)",
    '--env','LD_LIBRARY_PATH=/opt/gr86lib:/opt/dxvk',
    '--env','VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json',
    'gr86-vmvga-emmc-probe:local','python3','/opt/dualpair.py',
    '--qemu','/opt/qemu-proven','--roms','/opt/roms',
    '--fhi','/opt/data/fhi.ifs','--qnx-root','/opt/data/QNX_rfs.img',
    '--helper','/opt/data/helper.img','--host-ifs','/opt/data/hv-ifs.img',
    '--card','/opt/data/card.img','--qnx-probe','/opt/qnx-probe.py',
    '--linux-kernel','/opt/data/linux-kernel','--linux-disks',$linuxDisksWsl,
    '--output','/opt/out','--factory-port',[string]$FactoryPort,
    '--duration',[string]$DurationSec
)
$helperRevision = if ($CidHelperPath -match 'helper-(v[0-9]+)') { $Matches[1] } else { 'unlabeled' }
$dockerArgs += @('--helper-revision',$helperRevision)
if ($UsePrivateHdaRirbProbe -or $UseEs1370BusProxyProbe) { $dockerArgs += '--qnx-service-gate' }
if ($UseAplUart5aee) { $dockerArgs += '--apl-uart-5aee' }
if ($UseAplUart5ac0) { $dockerArgs += '--apl-uart-5ac0' }
if ($UseAplUart5abc) { $dockerArgs += '--apl-uart-5abc' }
if ($UseAplVtd) { $dockerArgs += '--apl-vtd' }
if ($UseAplSpi) { $dockerArgs += '--apl-spi' }
if ($UseUnixLink) { $dockerArgs += '--unix-link' }
if ($IntegratedCid) {
    $dockerArgs += @('--integrated-cid','--cid-helper-sha256',
                     $CidHelperSha256.ToLowerInvariant(),'--cid-screen-conf',$CidScreenConf)
}
if ($UseStockAirTransmitter) { $dockerArgs += '--air-transmitter' }
if ($UseCidCacheQemu) { $dockerArgs += '--cid-cache-qemu' }
if ($ExposeCidCacheViewer) { $dockerArgs += '--expose-cid-cache-viewer' }
if ($ObserveCidServiceGate) { $dockerArgs += '--observe-cid-service-gate' }
if ($ObserveCidSlm) { $dockerArgs += '--observe-cid-slm' }
if ($TraceCidGpioValue) { $dockerArgs += '--trace-cid-gpio-value' }
if ($ObserveWindowRouterSpawn) { $dockerArgs += '--observe-windowrouter-spawn' }
if ($ObserveVehicleBootGates) { $dockerArgs += '--observe-vehicle-boot-gates' }
if ($ObserveSlaveControllerGate) { $dockerArgs += '--observe-slavecontroller-gate' }
if ($PassiveStockObservation) { $dockerArgs += '--passive-stock-observation' }
if ($PersistentSerialRpc) {
    $dockerArgs += @('--control-dir','/opt/control','--session-seconds',[string]$SessionSec)
}
if ($EarlyServiceObserver) { $dockerArgs += '--early-service-observer' }
if ($ObservePowerUart) { $dockerArgs += '--observe-power-uart' }
if ($ModelColdBoot) { $dockerArgs += '--model-cold-boot' }
if ($AcknowledgeColdBoot) { $dockerArgs += '--acknowledge-cold-boot' }
if ($ModelAccessoryPower) { $dockerArgs += '--model-accessory-power' }
if ($ModelUartRtc) { $dockerArgs += '--model-uart-rtc' }
if ($ModelPanel) { $dockerArgs += '--model-panel' }
if ($TracePowerReads) { $dockerArgs += '--trace-power-reads' }
if ($SingleThreadTcg) { $dockerArgs += '--single-thread-tcg' }
if ($UsePitClock) { $dockerArgs += '--use-pit-clock' }
if ($QuietVmvga) { $dockerArgs += '--quiet-vmvga' }
if ($RamQnxInputs) { $dockerArgs += '--ram-qnx-inputs' }
if ($StockUpdateUsb) { $dockerArgs += '--stock-update-usb' }
if ($HvStorage) { $dockerArgs += '--hv-storage' }
if ($HvBackup) { $dockerArgs += '--hv-backup' }
if ($UpdateGdb) { $dockerArgs += '--update-gdb' }
if ($HvBootProfile) { $dockerArgs += @('--hv-boot-profile', $HvBootProfile.ToLowerInvariant()) }
if ($ResumeUpdate) {
    if (!$StockUpdateUsb -or !$deltaHash) { throw 'Missing A14 stock restart disk.' }
    $dockerArgs += @('--restart-digest', $deltaHash)
}
if ($RamFactoryTap) { $dockerArgs += '--ram-factory-tap' }
if ($EmmcSlot3) { $dockerArgs += '--emmc-slot3' }
if ($StartLinuxOnHostReady) { $dockerArgs += '--start-linux-on-host-ready' }
if ($EmmcMode -ne 'stock') { $dockerArgs += @('--emmc-mode',$EmmcMode) }
if ($ObserveLinuxHome) { $dockerArgs += '--observe-linux-home' }
if ($WhpxLinux) {
    $dockerArgs += '--whpx-linux'
    $display = if ($ShowLinuxWindow) { 'gtk' } else { 'none' }
    $peerArgs = @('--linux-memory-mib', $LinuxMemoryMiB)
    # Record the hash already verified on this launch. The manual
    # comparison mode alone cannot tell the two staged roots apart.
    if ($AirBase -and $AirBaseSha256) { $peerArgs += @('--base-sha256', $AirBaseSha256.ToLowerInvariant()) }
    if ($TestUsbMedia) { $peerArgs += '--test-usb-media' }
    if ($StockUpdateUsb) { $peerArgs += '--stock-update-usb' }
    if ($DspUpdateTrial) { $peerArgs += '--dsp-update-trial' }
    if ($ProjectionLink) { $peerArgs += '--projection-link' }
    if ($HydraCard) { $peerArgs += '--hydra-card' }
    if ($Mic2) { $peerArgs += @('--mic2', $Mic2.ToLowerInvariant()) }
    if ($HydraUart) { $peerArgs += '--hydra-uart' }
    if ($VirtualController) { $peerArgs += '--virtual-controller' }
    if ($DiscoveryCheck) { $peerArgs += '--discovery-check' }
    if ($ServiceCheck) { $peerArgs += '--service-check' }
    if ($TwoAclBuffers) { $peerArgs += '--two-acl' }
    if ($PromptCheck) { $peerArgs += '--prompt-check' }
    if ($BenchHost) { $peerArgs += @('--bench-host', $BenchHost.ToLowerInvariant()) }
    if ($ControllerCheck) { $peerArgs += '--controller-check' }
    if ($MediaCheck) { $peerArgs += '--media-check' }
    if ($ReceiverLink) { $peerArgs += '--receiver-link' }
    if ($ReceiverCheck) { $peerArgs += '--receiver-check' }
    if ($PhonePortCheck) { $peerArgs += '--phone-port-check' }
    if ($PhoneLinkCheck) { $peerArgs += @('--phone-link-check', $PhoneLinkCheck.ToLowerInvariant()) }
    if ($PairedFirstRequest) { $peerArgs += '--paired-first-request' }
    if ($PairedProjection) { $peerArgs += '--paired-projection' }
    if ($AutoVirtualPair) { $peerArgs += '--auto-virtual-pair' }
    & py -3.12 -B "$PSScriptRoot/run_pair_whpx.py" --disks $linuxDisks --base $airPath --display $display --control $controlDir --settings-probe $SettingsProbe --linux-cpus $LinuxCpus --linux-clock $LinuxClock --drm-cpu $DrmCpu @peerArgs -- @dockerArgs
} else {
    & docker @dockerArgs
}
if ($LASTEXITCODE -ne 0) { throw "Bounded paired QNX/Linux probe exited $LASTEXITCODE; inspect $out" }
