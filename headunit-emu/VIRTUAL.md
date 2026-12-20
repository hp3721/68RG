LLM Generated...

# Isolated controller, receiver and media checks

Build and verify the projection profile first using [README.md](README.md). These tests exercise the virtual board, local protocol fixtures and the guest's own services. Follow [CARPLAY.md](CARPLAY.md) for the separately provisioned wireless profile.

## Controller and receiver on loopback

The controller fixture runs headless over a private link. `-MediaCheck` also sets up loopback-only media port checks. From PowerShell, run one session at a time.

```powershell
$homeScript = '.\tools\graphics\start_a14_home.ps1'
& $homeScript -ProjectionLink -ControllerCheck -Headless -SessionSec 300
& $homeScript -ProjectionLink -ControllerCheck -MediaCheck -Headless -SessionSec 300
```

The receiver has a separate disposable image. Its parent is the telephone observer, which is itself built from the projection image. Rebuilding a parent changes its digest and requires rebuilding its children.

```bash
bash tools/graphics/stock_systemd_adapter/stage_telephone.sh
bash tools/graphics/stock_systemd_adapter/stage_receiver.sh
```

```powershell
& $homeScript -ProjectionLink -ReceiverLink -CheckOnly
& $homeScript -ProjectionLink -ReceiverCheck -Headless -SessionSec 300
```

The receiver check exercises a local controller exchange. The visible `-ReceiverLink` option is available separately. Keep `-ControllerCheck` and `-ReceiverCheck` in separate runs.

## Optional virtual Bluetooth controller

Use the patched Windows build and stage the SDIO runtime according to [qemu/README.md](qemu/README.md). `tools/graphics/sdio_lab/whpx_runtime.py` checks the staged runtime and its library inventory against `tmp/a14-home/hydra.json`. `-Mic2 high` or `-Mic2 low` additionally needs the North GPIO build and `hydra-north.json`. Neither setting is needed for a basic controller test.

Install the Windows x64 Rust toolchain plus its matching linker. The UART peer has no external Rust crate dependencies and its build uses Cargo offline. In Ubuntu, obtain the unmodified BlueZ 5.88 source archive. The controller builder checks the exact archive length and SHA-256 before extracting the needed sources. It compiles a pipe-only controller with local synthetic link tests.

```bash
mkdir -p tmp/hci-reference
curl -fL https://www.kernel.org/pub/linux/bluetooth/bluez-5.88.tar.xz -o tmp/hci-reference/bluez-5.88.tar.xz
echo '6952c39eb5f8b0ee712cc50ab3bcff03be17c410dd97ca640f4849d9a1653ba3  tmp/hci-reference/bluez-5.88.tar.xz' | sha256sum -c -
```

Back in PowerShell, build the peer, verify the two runtime profiles and try the synthetic service discovery fixture.

```powershell
powershell.exe -NoProfile -File tools/graphics/radio_peer/build.ps1
py -3.12 -B tools/graphics/radio_peer/stage_controller.py
& $homeScript -ProjectionLink -VirtualController -CheckOnly
& $homeScript -ProjectionLink -ControllerCheck -Headless -ServiceCheck -SessionSec 300
```

The first fixture can reach service discovery without a physical adapter. `-PromptCheck` is a separate synthetic prompt fixture that declines comparison. It requires `-ControllerCheck -Headless` and excludes `-ServiceCheck`.

## Optional private host

Manual comparison tests also require the separately installed Bumble host. Use a fresh target on Windows x64 CPython 3.12. The packaged requirements record its exact versions. The runtime checks the complete executable file inventory. Keep bytecode generation disabled in this private target.

```powershell
py -3.12 -B -m pip install --require-hashes --only-binary=:all: --no-compile --no-deps --target tmp/hci-reference/controller-0236 -r tools/graphics/portable/bench-requirements.txt
& $homeScript -ProjectionLink -BenchHost decline -ControllerCheck -Headless -CheckOnly
& $homeScript -ProjectionLink -BenchHost decline -ControllerCheck -Headless -SessionSec 300
```

A dependency or private stack digest mismatch stops the optional test. Check platform, Python version and wheel availability before retrying in a clean target. Do not edit the expected digest to make an unknown build pass.

## Optional receiver extensions

From Ubuntu, run `bash tools/graphics/stock_systemd_adapter/stage_receiver.sh` with **one** option from the table. Each variant gets its own root and JSON pin under `tmp/a14-home/`. All rows assume a fresh or verified `tel-profile.json`, the projection launcher and the virtual controller. Add `-SessionSec 300` for a bounded test. `-CheckOnly` validates the selected variant first.

| Ubuntu staging option | Additional PowerShell switches after `-ProjectionLink` |
| --- | --- |
| `--phone-port` | `-ReceiverCheck -PhonePortCheck -VirtualController -Headless` |
| `--phone-link` | `-ReceiverLink -PhoneLinkCheck local -VirtualController -Headless` |
| `--sdp-counts` | `-ControllerCheck -ServiceCheck -SdpCounters -Headless` |
| `--iap-client-only` | `-ControllerCheck -ServiceCheck -IapClient -Headless` |
| `--iap-client` | `-ControllerCheck -ServiceCheck -IapClient -SdpCounters -Headless` |
| `--iap-route` | `-ReceiverLink -IapRoute -BenchHost compare-capabilities` |
| `--iap-offer` | `-ReceiverLink -IapRoute -VirtualOffer -BenchHost compare-capabilities` |

The last two rows are visible comparison runs with a private host. A person must confirm the comparison on the local test UI. The optional virtual offer belongs only in this isolated emulator.

## Automatic pairing between virtual peers

Use the ordinary receiver image, the virtual controller and the pinned Bumble host above. Start with a successful visible Home check. Run these from PowerShell, one at a time.

```powershell
$pair = @{
    ProjectionLink = $true
    ReceiverLink = $true
    VirtualController = $true
    BenchHost = 'compare-iap'
    AutoVirtualPair = $true
    AclBuffers = 2
}
& $homeScript @pair -CheckOnly
& $homeScript @pair -SessionSec 300
```

The fixture navigates from Caution or Home to Phone > Add Device, compares the two virtual numbers and confirms only a match. Check virtual authentication and encryption milestones before ending the session. The peer keeps its keys in memory and the guest boots with a disposable overlay. Expect a fresh comparison on a new boot.

## Finding results

The host prints an output directory for the paired run and another directory for the Linux disks. Inspect the relevant guest readiness, controller or receiver result and shutdown status before declaring a pass. Exit status alone does not prove a media session. Keep raw screens, serial output and run folders local to the receiving machine.
