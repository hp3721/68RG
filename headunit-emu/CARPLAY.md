LLM Generated...

# A14 wireless CarPlay

Build the combined QNX + Linux Home profile using [README.md](README.md). Start with the automatic virtual-pairing check in [VIRTUAL.md](VIRTUAL.md). The wireless CarPlay profile adds a disposable Linux receiver root and a Windows supervisor for the stock iAP2 and AirPlay services.

## Build and check the wireless profile offline

Use WSL Ubuntu in the extracted workspace. Complete the projection build and stage the telephone parent once. Reuse the telephone parent if it belongs to this projection build.

```bash
bash tools/graphics/stock_systemd_adapter/stage_telephone.sh
bash tools/graphics/stock_systemd_adapter/stage_receiver.sh --iap-projection
```

The stage script derives a new receiver root and writes `tmp/a14-home/iap-projection.json`. Its build inputs come from the verified local A14 archive. For a separate diagnostic build, prefix the last command with `GR86_STAGE_NATIVE_SCREEN_REQUEST=1` to test the stock screen-release and RequestUI sequence, or `GR86_STAGE_EMU_CARPLAY_UI=1` to test the emulator's Home connection callback. Record the flags used for each build. The receiver variants share a profile filename.

For visible CarPlay frames in QEMU, stage the emulator-only Weston GBM guard
and IVI video overlay from the same pinned receiver image. This makes a new
disposable root and leaves the factory receiver and original A14 image intact.

```powershell
py -3.12 -B tools/graphics/stage_weston_gbm_guard.py
```

The script writes `tmp/a14-home/carplay-video-shim.json`. These display
adapters are for nested QEMU rendering and must not be installed on a car.

In PowerShell, validate the image chain and virtual peripherals before scheduling a live session.

```powershell
$homeScript = '.\tools\graphics\start_a14_home.ps1'
$wireless = @{
    ProjectionLink = $true
    ReceiverLink = $true
    VirtualController = $true
    BenchHost = 'compare-iap'
    AutoVirtualPair = $true
    AclBuffers = 2
    Mic2 = 'high'
    PairedProjection = $true
    CarplayVideoShim = $true
}
& $homeScript @wireless -CheckOnly
```

`-CheckOnly` returns before reserving the guest slot or opening phones or radios. It checks the image chain and staged virtual peripherals. The actual wireless session checks its additional Windows prerequisites at launch.

## Live prerequisites

Use a single operator in a separately authorized emulator session. The Windows host needs an existing bond to the test phone, the reviewed RZ616 driver, Windows WLAN service, a locally built Wi-Fi helper from `tools/bench/wifi_group.ps1`, and the reviewed paired transport executable at `tmp/a14-home/paired-phone.exe`. That executable is an external lab input. The supervisor checks its SHA-256 against the source pin. For the development identity, use an authorized local certificate bundle and matching private key provisioned for the lab. This source export uses `tmp/a14-home/private-identity` for that private input. Keep it and the locally generated metadata out of handoffs.

After the lab prerequisites and ownership are confirmed, the same PowerShell command uses `-SessionSec 950` in place of `-CheckOnly`. Automatic comparison applies to the emulator's virtual peer. Respond to any phone prompts locally. The temporary AP, forwards and guest belong to the session.

## Read the result

Read each milestone on its own: virtual authentication and encryption, phone association, initial AirPlay SETUP and RECORD, the controller response, stock screen ownership, a second SETUP for screen stream type 110, timing exchange, screen TCP payload, decoded frames and the Home connection state. The native screen and Home callback fixtures cover local call paths. A controller HTTP 200 alone establishes only the controller response. A stock session end invalidates the associated media lease. Keep raw guest output and phone-derived data local. The ZIP verifier checks source integrity. Live CarPlay requires its own run.
