<#
Start the isolated A14 QNX + WHPX Linux pair using locally staged inputs.
The default is the left-only native QEMU window and A14 switch panel.
The control-free fallback uses the earlier touch-only staged images.
-ProjectionLink selects the isolated projection build with the same panel.
-ControllerCheck requires -ProjectionLink and -Headless. It uses only virtual devices.
-HydraCard selects an independently built QEMU with a virtual Bluetooth
class on the SDIO controller. -HydraUart also links COM2 to a private
BCSP peer. -VirtualController adds a pipe-only BlueZ controller to that
peer. -DiscoveryCheck adds a second isolated controller for a headless
test of the stock Add Device flow. -ServiceCheck adds three read-only
SDP searches on that private link. -ProfileCheck uses a separate, read-only
telephone observer on that fixture. -Mic2 low or high adds the optional
North GPIO bank to the virtual board. Only -PairedFirstRequest,
-PairedProjection and -PhoneLinkCheck paired use Windows Bluetooth.
-PromptCheck runs only with the private pair. It stops collecting frames
before the pairing prompt and declines comparison. Omit -ServiceCheck.
-BenchHost decline checks a private Bumble host in the headless pair.
-BenchHost compare requires the visible pair and local manual confirmation.
-BenchHost compare-hfp also requests the normal Hands-Free connection on
an approved encrypted virtual link when the guest has not begun discovery.
-BenchHost compare-iap adds a phone-side service on that same virtual
server. By default its RFCOMM channel ends at local link setup.
-BenchHost compare-capabilities runs a virtual-only receiver test with
-ProjectionLink -ReceiverLink -IapRoute and the default two ACL buffers.
-VirtualOffer selects the optional offer profile for this test. The
default profile keeps the receiver on the existing iAP route.
-PairedFirstRequest explicitly uses Windows Bluetooth once with one
remembered phone through its first empty request. Requires visible
ReceiverLink, compare-iap and two ACL buffers. No frame capture.
-PairedProjection opts into a paired phone and a temporary Wi-Fi access
point. Use -ProjectionLink -ReceiverLink -VirtualController -BenchHost
compare-iap -Mic2 high with the visible panel and two ACL buffers.
It selects its own IapRoute and IapClient build.
-SdpCounters selects a separate diagnostic root for virtual service discovery.
It counts named WCM function entries without reading arguments or packets.
-IapClient registers one observer with the stock iAP2 broker. It observes
list events without opening any device. Only virtual runs may add -SdpCounters.
-IapRoute adds the emulator-only AAAM lifecycle observer to IapClient.
It stays isolated from the Windows phone unless PairedProjection is set.
ServiceCheck and manual virtual comparisons give A14 two ACL buffers.
-AclBuffers 1 reproduces the original single-buffer BlueZ controller.
The peer and the serial framing stay unchanged.
-MediaCheck uses fixed loopback forwards for the receiver, events and screen
with the isolated -ControllerCheck. No Wi-Fi interfaces are exposed.
-ReceiverLink selects the separate paired receiver root and loopback forwards.
-ReceiverCheck runs one local controller exchange using the bridge encoder
on a dedicated headless ReceiverLink boot. Neither starts an AP or radio.
-PhonePortCheck adds a separate PCI serial loopback to that check only.
-PhoneLinkCheck local runs A14 link negotiation against a local test peer.
-PhoneLinkCheck paired uses Windows Bluetooth once with one remembered
phone and ends at the first empty request. No identity or Wi-Fi exchange.
Use -CheckOnly to verify the local profile without reserving any hardware.
#>
param(
    [ValidateRange(60,3600)][int]$SessionSec = 900,
    [switch]$Headless,
    [switch]$PanelTrace,
    [switch]$TouchOnly,
    [switch]$ProjectionLink,
    [switch]$TestUsbMedia,
    [switch]$StockUpdateUsb,
    [switch]$UpdateTrace,
    [switch]$UpdateGdb,
    [switch]$HvStorage,
    [switch]$HvBackup,
    [switch]$SaveUpdate,
    [switch]$DspUpdateTrial,
    [switch]$DspFlashModel,
    [ValidateSet('Normal','Mirror')][string]$HvBootProfile,
    [ValidatePattern('^[a-z0-9_]{8}$')][string]$ResumeUpdate,
    [switch]$ControllerCheck,
    [switch]$ReceiverLink,
    [switch]$ReceiverCheck,
    [switch]$PhonePortCheck,
    [ValidateSet('local','paired')][string]$PhoneLinkCheck,
    [switch]$MediaCheck,
    [switch]$HydraCard,
    [switch]$HydraUart,
    [switch]$VirtualController,
    [switch]$DiscoveryCheck,
    [switch]$ServiceCheck,
    [switch]$PromptCheck,
    [ValidateSet('decline','compare','compare-hfp','compare-iap','compare-capabilities')][string]$BenchHost,
    [switch]$PairedFirstRequest,
    [switch]$PairedProjection,
    [switch]$WestonFirstFault,
    [switch]$WestonGbmGuard,
    [switch]$CarplayVideoShim,
    [switch]$AutoVirtualPair,
    [switch]$ProfileCheck,
    [switch]$SdpCounters,
    [switch]$IapClient,
    [switch]$IapRoute,
    [switch]$VirtualOffer,
    [ValidateSet(1,2)][int]$AclBuffers = 2,
    [ValidateSet('low','high')][string]$Mic2,
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
if ($PanelTrace -or $UpdateTrace -or $TestUsbMedia -or $StockUpdateUsb -or $UpdateGdb -or
        $HvStorage -or $HvBackup -or $HvBootProfile -or $SaveUpdate -or $ResumeUpdate -or
        $DspFlashModel -or $DspUpdateTrial) {
    throw 'The minimal handoff supports Home and projection profiles. Use the full development setup for USB and update experiments.'
}
Set-StrictMode -Version Latest
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
# Validate before BenchHost can supply a virtual controller implicitly.
if ($PairedProjection) {
    if (!$ProjectionLink -or !$ReceiverLink -or !$VirtualController -or $Headless -or
        $BenchHost -ne 'compare-iap' -or $Mic2 -ne 'high' -or $AclBuffers -ne 2 -or
        $PairedFirstRequest -or $VirtualOffer -or $SdpCounters -or $PanelTrace -or $TouchOnly -or
        $ControllerCheck -or $ReceiverCheck -or $MediaCheck -or $DiscoveryCheck -or
        $ServiceCheck -or $PromptCheck -or $PhonePortCheck -or $PhoneLinkCheck) {
        throw 'PairedProjection requires visible ProjectionLink, ReceiverLink, VirtualController, BenchHost compare-iap, Mic2 high and two ACL buffers without other probes.'
    }
    $IapRoute = $true
}
if ($WestonFirstFault -and !$PairedProjection) {
    throw 'WestonFirstFault requires the isolated paired projection profile.'
}
if ($WestonGbmGuard -and (!$PairedProjection -or $WestonFirstFault)) {
    throw 'WestonGbmGuard requires the isolated paired projection profile without the fault witness.'
}
if ($CarplayVideoShim -and (!$PairedProjection -or $WestonFirstFault -or $WestonGbmGuard)) {
    throw 'CarplayVideoShim requires the isolated paired projection profile without other Weston diagnostics.'
}
if ($AutoVirtualPair -and (!$ProjectionLink -or !$ReceiverLink -or !$VirtualController -or
        $Headless -or $BenchHost -ne 'compare-iap' -or $AclBuffers -ne 2)) {
    throw 'AutoVirtualPair requires a visible private compare-iap receiver with two virtual ACL buffers.'
}
if ($PanelTrace -and ($TouchOnly -or $BenchHost -or $PhoneLinkCheck -or $PhonePortCheck -or
        $PairedFirstRequest -or $ControllerCheck -or $ReceiverCheck -or $DiscoveryCheck)) {
    throw 'PanelTrace requires a private panel session without phone or pairing tests.'
}
if ($ProjectionLink -and $TouchOnly) { throw 'ProjectionLink requires the paired panel. Omit TouchOnly.' }
if ($TestUsbMedia -and !$ProjectionLink) { throw 'TestUsbMedia requires ProjectionLink.' }
if ($StockUpdateUsb -and !$TestUsbMedia) { throw 'StockUpdateUsb requires TestUsbMedia.' }
if ($HvBootProfile -and !$HvStorage) { throw 'HvBootProfile requires HvStorage.' }
if ($HvBackup -and !$HvBootProfile) { throw 'HvBackup requires HvBootProfile.' }
if ($SaveUpdate -and (!$HvBackup -or !$UpdateTrace -or $UpdateGdb)) {
    throw 'SaveUpdate needs the isolated expanded USB card and trace without GDB.'
}
if ($DspFlashModel -and !$DspUpdateTrial -and (!$SaveUpdate -or !$ResumeUpdate)) {
    throw 'DspFlashModel needs a DSP trial or a saved DSP image for readback.'
}
if ($DspUpdateTrial -and (!$ResumeUpdate -or !$HvBackup -or $UpdateGdb)) {
    throw 'DspUpdateTrial uses the isolated restored USB pair with a backup volume and no debugger.'
}
if ($ResumeUpdate -and (!$UpdateTrace -or !$HvBootProfile -or $ResumeUpdate -cnotmatch '^[a-z0-9_]{8}$')) {
    throw 'ResumeUpdate requires a matching isolated HV boot profile and trace.'
}
if ($UpdateGdb -and !$UpdateTrace) { throw 'UpdateGdb requires UpdateTrace.' }
if (($UpdateTrace -or $HvStorage) -and (!$StockUpdateUsb -or !$Headless -or $PanelTrace -or $TouchOnly -or
        $VirtualController -or $ReceiverLink -or $PhoneLinkCheck -or $PhonePortCheck -or
        $PairedFirstRequest -or $PairedProjection -or $BenchHost -or $ControllerCheck -or
        $ReceiverCheck -or $DiscoveryCheck -or $MediaCheck -or $ServiceCheck -or $PromptCheck)) {
    throw 'UpdateTrace and HvStorage require the isolated headless StockUpdateUsb pair without other probes.'
}
if ($VirtualOffer -and (!$IapRoute -or $BenchHost -ne 'compare-capabilities')) {
    throw 'VirtualOffer requires IapRoute and BenchHost compare-capabilities.'
}
if ($BenchHost -eq 'compare-capabilities' -and (!$IapRoute -or !$ReceiverLink -or $AclBuffers -ne 2)) {
    throw 'Compare-capabilities requires visible ReceiverLink with IapRoute, two ACL buffers and no other probes.'
}
if ($IapRoute) {
    if ($PairedFirstRequest -or $PhoneLinkCheck -or $PhonePortCheck -or
        $SdpCounters -or $ReceiverCheck -or $PromptCheck) {
        throw 'IapRoute cannot share a first-request check, counters or other probes.'
    }
    $IapClient = $true
}
if ($IapClient -and !(($ReceiverLink -and $BenchHost -in @('compare-iap','compare-capabilities')) -or
                      ($ControllerCheck -and $ServiceCheck))) {
    throw 'IapClient needs a visible iAP comparison or a private service check.'
}
if ($IapClient) { $ProfileCheck = $true }
if ($PairedFirstRequest -and (!$ProjectionLink -or !$ReceiverLink -or $Headless -or
    $BenchHost -ne 'compare-iap' -or $AclBuffers -ne 2 -or $SdpCounters -or
    $ControllerCheck -or $ReceiverCheck -or $MediaCheck -or $DiscoveryCheck -or
    $ServiceCheck -or $PromptCheck -or $PhonePortCheck -or $PhoneLinkCheck)) {
    throw 'PairedFirstRequest requires visible ReceiverLink with compare-iap, two ACL buffers and no other checks.'
}
if ($MediaCheck -and !$ControllerCheck) { throw 'MediaCheck requires ControllerCheck.' }
if ($ReceiverCheck -and !$Headless) { throw 'ReceiverCheck requires Headless.' }
if ($PhonePortCheck -and (!$ReceiverCheck -or !$VirtualController -or $DiscoveryCheck -or $BenchHost)) {
    throw 'PhonePortCheck needs ReceiverCheck and VirtualController without a pairing test.'
}
if ($ReceiverCheck) { $ReceiverLink = $true }
if ($PhoneLinkCheck -and (!$ReceiverLink -or !$VirtualController -or !$Headless -or
    $PhonePortCheck -or $DiscoveryCheck -or $ServiceCheck -or $PromptCheck -or $BenchHost -or
    ($PhoneLinkCheck -eq 'paired' -and $ReceiverCheck))) {
    throw 'A phone link needs Headless, ReceiverLink and VirtualController. Only local can use ReceiverCheck.'
}
if ($ReceiverLink -and (!$ProjectionLink -or $ControllerCheck -or $MediaCheck)) {
    throw 'ReceiverLink needs ProjectionLink without a controller fixture.'
}
if ($ServiceCheck) { $DiscoveryCheck = $true }
$manualCompare = $BenchHost -in @('compare','compare-hfp','compare-iap','compare-capabilities')
$pairedDiscovery = $ServiceCheck -or $manualCompare
if ($PSBoundParameters.ContainsKey('AclBuffers') -and !$pairedDiscovery) {
    throw 'AclBuffers requires a virtual service check or manual comparison.'
}
if ($SdpCounters) {
    if ($PhoneLinkCheck -or $PhonePortCheck -or $ReceiverCheck -or
            !(($ServiceCheck -and $ControllerCheck) -or
              ($ReceiverLink -and $BenchHost -in @('compare','compare-hfp','compare-iap')))) {
        throw 'SdpCounters needs a private service check or a visible ReceiverLink comparison.'
    }
    $ProfileCheck = $true
}
if ($PromptCheck) {
    if ($ServiceCheck -or !$ControllerCheck) { throw 'PromptCheck needs ControllerCheck without ServiceCheck.' }
    $DiscoveryCheck = $true
}
if ($BenchHost) {
    if ($DiscoveryCheck -or $TouchOnly -or !$ProjectionLink -or
        ($BenchHost -eq 'decline' -and !($Headless -and $ControllerCheck)) -or
        ($manualCompare -and ($Headless -or $ControllerCheck))) {
        throw 'Use an exclusive projection pair. Decline needs Headless and ControllerCheck. Compare requires a visible window without ControllerCheck.'
    }
    $VirtualController = $true
}
if ($ProfileCheck -and !$BenchHost -and (!$ControllerCheck -or !($ServiceCheck -or $PromptCheck))) {
    throw 'ProfileCheck requires ControllerCheck and a private service or prompt fixture.'
}
if ($DiscoveryCheck) {
    if (!$Headless) { throw 'DiscoveryCheck requires Headless.' }
    $VirtualController = $true
}
if ($VirtualController) { $HydraUart = $true }
if ($Mic2) { $HydraCard = $true }
if ($HydraUart) { $HydraCard = $true }
if ($HydraCard -and !$ProjectionLink) { throw 'HydraCard requires ProjectionLink.' }
if ($ControllerCheck -and (!$ProjectionLink -or !$Headless)) {
    throw 'ControllerCheck requires ProjectionLink and Headless.'
}
$profileFile = if ($ProjectionLink) { 'projection.json' } elseif ($TouchOnly) { 'pair.json' } else { 'panel.json' }
$profilePath = Join-Path $root "tmp\a14-home\$profileFile"

function Confirm-A14Input($item, [string]$pattern, [string]$role) {
    if ($item.file -cnotmatch $pattern -or $item.sha256 -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid local A14 $role entry."
    }
    $path = Join-Path $root $item.file
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing staged A14 $role." }
    if (($CheckOnly -or $role -eq 'snapshot base') -and (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $item.sha256) {
        throw "Changed A14 $role."
    }
}

if (!(Test-Path -LiteralPath $profilePath -PathType Leaf)) {
    throw 'Missing private A14 profile. See README.md and images/.'
}
$pins = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json
if ($pins.board -cne 'TG1CMM-A14-FHI-VMware') { throw 'Wrong board profile.' }
if (!$TouchOnly -and $pins.controls -cne 'cid-ser8') { throw 'Expected the paired panel helper.' }
Confirm-A14Input $pins.helper '^tmp/stock-boot-trace\.[A-Za-z0-9]{8}/helper\.img$' 'board'
Confirm-A14Input $pins.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'Linux'
if ($ProfileCheck -or $ReceiverLink -or $StockUpdateUsb) {
    $extension = Get-Content -Raw -LiteralPath (Join-Path $root 'tmp\a14-home\tel-profile.json') | ConvertFrom-Json
    if ($extension.base_sha256 -ine $pins.linux.sha256) { throw 'Stale telephone observer base.' }
    Confirm-A14Input $extension.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'telephone observer'
    $pins.linux = $extension.linux
}
if ($ReceiverLink -or $SdpCounters -or $IapClient -or $StockUpdateUsb) {
    $rxProfile = if ($VirtualOffer) { 'iap-offer.json' }
                 elseif ($PairedProjection) { 'iap-projection.json' }
                 elseif ($IapRoute) { 'iap-route.json' }
                 elseif ($IapClient -and $SdpCounters) { 'iap-client.json' }
                 elseif ($IapClient) { 'iap-client-only.json' }
                 elseif ($SdpCounters) { 'sdp-counts.json' }
                 elseif ($PhoneLinkCheck) { 'phone-link.json' }
                 elseif ($PhonePortCheck) { 'phone-port.json' }
                 else { 'receiver.json' }
    $rx = Get-Content -Raw -LiteralPath (Join-Path $root "tmp\a14-home\$rxProfile") | ConvertFrom-Json
    if ($rx.base_sha256 -ine $pins.linux.sha256) { throw 'Stale paired receiver base.' }
    Confirm-A14Input $rx.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'paired receiver'
    $pins.linux = $rx.linux
}
if ($WestonFirstFault) {
    $fault = Get-Content -Raw -LiteralPath (Join-Path $root 'tmp\a14-home\weston-first-fault.json') | ConvertFrom-Json
    if ($fault.base_sha256 -ine $pins.linux.sha256) { throw 'Stale Weston first-fault base.' }
    Confirm-A14Input $fault.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'Weston first-fault image'
    $pins.linux = $fault.linux
}
if ($WestonGbmGuard) {
    $guard = Get-Content -Raw -LiteralPath (Join-Path $root 'tmp\a14-home\weston-gbm-guard.json') | ConvertFrom-Json
    if ($guard.base_sha256 -ine $pins.linux.sha256) { throw 'Stale Weston GBM guard base.' }
    Confirm-A14Input $guard.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'Weston GBM guard image'
    $pins.linux = $guard.linux
}
if ($CarplayVideoShim) {
    $video = Get-Content -Raw -LiteralPath (Join-Path $root 'tmp\a14-home\carplay-video-shim.json') | ConvertFrom-Json
    if ($video.base_sha256 -ine $pins.linux.sha256) { throw 'Stale CarPlay video shim base.' }
    Confirm-A14Input $video.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'CarPlay video shim image'
    $pins.linux = $video.linux
}
if ($StockUpdateUsb) {
    $usbPin = Get-Content -Raw -LiteralPath (Join-Path $root 'tmp\a14-home\usb-stock.json') | ConvertFrom-Json
    if ($usbPin.base_sha256 -ine $pins.linux.sha256) { throw 'Stale USB observer base.' }
    Confirm-A14Input $usbPin.linux '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' 'USB observer'
    $pins.linux = $usbPin.linux
}
Confirm-A14Input $pins.diagnostic '^tmp/systemd-diag\.[A-Za-z0-9]{8}/root-diagnostic\.img$' 'diagnostic'
Confirm-A14Input $pins.card '^tmp/qnx-linux-vmvga-runs/input-[a-f0-9]{32}/card\.img$' 'snapshot base'
# The underlying paired runner authenticates the staged helper and Linux
# image on every start. The guest card is opened as a read-only snapshot base.
$options = @{
    DiagnosticRoot = $pins.diagnostic.file
    CardCopy = $pins.card.file
    AirBase = $pins.linux.file
    AirBaseSha256 = $pins.linux.sha256
    CidHelperPath = $pins.helper.file
    CidHelperSha256 = $pins.helper.sha256
    CidScreenConf = 'graphics-dual.conf'
    UseEs1370BusProxyProbe = $true
    IntegratedCid = $true
    UseAplUart5aee = $true
    UseAplUart5ac0 = $true
    UseAplUart5abc = $true
    UseAplI2c = $true
    UseAplVtd = $true
    UseAplSpi = $true
    UseUnixLink = $true
    LinuxCpus = 3
    UseStockAirTransmitter = $true
    PassiveStockObservation = $true
    PersistentSerialRpc = $true
    EarlyServiceObserver = $true
    DurationSec = 300
    SessionSec = $SessionSec
    ObservePowerUart = $true
    ModelColdBoot = $true
    AcknowledgeColdBoot = $true
    ObserveLinuxHome = $true
    ModelAccessoryPower = $true
    ModelUartRtc = $true
    QuietVmvga = $true
    RamQnxInputs = $true
    TracePowerReads = $true
    EmmcMode = 'madt'
    WhpxLinux = $true
    StartLinuxOnHostReady = $true
    ShowLinuxWindow = !$Headless
}
if (!$TouchOnly) {
    $options.ModelPanel = $true
    $options.DrmCpu = '1'
    $options.LinuxClock = 'tsc'
}
if ($PanelTrace -or $UpdateTrace) {
    $scope = if ($UpdateTrace) { 'update' } else { 'panel' }
    $trace = Get-Content -Raw -LiteralPath (Join-Path $root "tmp\a14-home\$scope-trace.json") | ConvertFrom-Json
    if ($UpdateTrace -and $trace.image -cne '3a5b18ee76a0e76a809b0bff06be54526510379d6197322c582688ee90ff2616') {
        throw 'Unexpected hypervisor update trace image.'
    }
    Confirm-A14Input $trace '^tmp/qemu-air-path\.[A-Za-z0-9]{8}/libgr86-air-path\.so$' "$scope observer"
    $options.AirPathPlugin = $trace.file
    $options.AirPathSha256 = $trace.sha256
}
if ($ProjectionLink) {
    $options.ProjectionLink = $true
    $options.LinuxMemoryMiB = 3072
    $options.RamFactoryTap = $true
    if ($TestUsbMedia) { $options.TestUsbMedia = $true }
    if ($StockUpdateUsb) { $options.StockUpdateUsb = $true }
    if ($HvStorage) { $options.HvStorage = $true }
    if ($HvBackup) { $options.HvBackup = $true }
    if ($SaveUpdate) { $options.SaveUpdate = $true }
    if ($DspUpdateTrial) { $options.DspUpdateTrial = $true }
    if ($DspFlashModel) { $options.DspFlashModel = $true }
    if ($UpdateGdb) { $options.UpdateGdb = $true }
    if ($HvBootProfile) { $options.HvBootProfile = $HvBootProfile }
    if ($ResumeUpdate) { $options.ResumeUpdate = $ResumeUpdate }
    if ($ControllerCheck) { $options.ControllerCheck = $true }
    if ($MediaCheck) { $options.MediaCheck = $true }
    if ($ReceiverLink) { $options.ReceiverLink = $true }
    if ($ReceiverCheck) { $options.ReceiverCheck = $true }
    if ($PhonePortCheck) { $options.PhonePortCheck = $true }
    if ($PhoneLinkCheck) { $options.PhoneLinkCheck = $PhoneLinkCheck.ToLowerInvariant() }
    if ($HydraCard) { $options.HydraCard = $true }
    if ($Mic2) { $options.Mic2 = $Mic2.ToLowerInvariant() }
    if ($HydraUart) { $options.HydraUart = $true }
    if ($VirtualController) { $options.VirtualController = $true }
    if ($DiscoveryCheck) { $options.DiscoveryCheck = $true }
    if ($ServiceCheck) { $options.ServiceCheck = $true }
    if ($pairedDiscovery -and $AclBuffers -eq 2) { $options.TwoAclBuffers = $true }
    if ($PromptCheck) { $options.PromptCheck = $true }
    if ($BenchHost) { $options.BenchHost = $BenchHost.ToLowerInvariant() }
    if ($PairedFirstRequest) { $options.PairedFirstRequest = $true }
    if ($PairedProjection) { $options.PairedProjection = $true }
    if ($AutoVirtualPair) { $options.AutoVirtualPair = $true }
}
if ($CheckOnly) {
    if ($HydraCard) {
        $boardArgs = @()
        if ($Mic2) { $boardArgs += '--north' }
        & py -3.12 -B (Join-Path $PSScriptRoot 'sdio_lab/whpx_runtime.py') @boardArgs
        if ($LASTEXITCODE -ne 0) { throw 'HydraCard runtime verification failed.' }
    }
    if ($HydraUart) {
        $peerCheck = @()
        if ($VirtualController) { $peerCheck += '--virtual-controller' }
        if ($BenchHost) { $peerCheck += '--bench-host' }
        & py -3.12 -B (Join-Path $PSScriptRoot 'radio_peer/runtime.py') @peerCheck
        if ($LASTEXITCODE -ne 0) { throw 'HydraUart runtime verification failed.' }
    }
    Write-Output 'A14 paired inputs verified. No reservation or guest started.'
    return
}
$token = 'GR86-A14-Home-' + [guid]::NewGuid().ToString('N')
. (Join-Path $PSScriptRoot 'a14_setup_slot.ps1')
$pairLauncher = Join-Path $PSScriptRoot 'run_qnx_vmvga_emmc_dualpair.ps1'
Invoke-A14SetupSlot -Workspace $root -Owner $token -Role Home -PairedPhone:($PairedFirstRequest -or $PhoneLinkCheck -eq 'paired') -PairedProjection:$PairedProjection -RunGuest {
    & $pairLauncher @options
}
