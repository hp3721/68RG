LLM Generated...

# GR86 / BRZ A14 emulator

I built this around my TG1CMM A14 head unit. The emulator boots QNX and Linux Home together, with an 800 × 480 touch view and a separate switch panel.

## Screenshots

| Startup Caution | Home |
| --- | --- |
| ![Startup Caution screen](docs/images/caution.png) | ![A14 Home screen](docs/images/home.png) |

| Software Update | Virtual Phone |
| --- | --- |
| ![Software Update Ready to Install](docs/images/software-update.png) | ![Connecting to GR86 Bench](docs/images/virtual-phone-connecting.png) |

## Setup limits

The reference setup uses x64 Windows with WHPX, WSL 2 with Ubuntu 22.04 named `Ubuntu`, and Docker Desktop with WSL integration. Live wireless CarPlay also depends on the reviewed MediaTek RZ616 Wi-Fi driver, the Windows Bluetooth adapter and stack, and an already-paired physical iPhone. Home and automatic virtual pairing run without physical radios.

## Build and run

Use a short, space-free NTFS path such as `C:\GR86` and its WSL mount `/mnt/c/GR86`. Keep LF line endings, use x64 Python 3.12, and the 64-bit .NET Framework C# compiler.

In Ubuntu WSL, install the guest build tools from the extraction root.

```bash
sudo apt-get update
sudo apt-get install -y build-essential binutils git curl ca-certificates pkg-config \
    python3 python3-venv tar xz-utils dpkg-dev e2fsprogs fdisk qemu-utils \
    libwayland-dev libwayland-bin wayland-protocols libxkbcommon-dev mtools dosfstools
```

Build both QEMU hosts and save the printed executable hashes. [QEMU build guide](qemu/README.md) · [Windows build guide](tools/graphics/portable/WINDOWS.md)

```powershell
py -3.12 -B tools/graphics/portable/pin_runtime.py --qnx-sha256 '<QNX_SHA256>' --windows-sha256 '<WINDOWS_SHA256>'
```

Build the guest inputs from your original A14 release in WSL. The reference SDK image is `cerroy/qnx700:1.0`. [QNX SDK and image build guide](images/README.md)

```bash
python3 -B images/prepare.py --zip US/rb_update_2025_GR86_HU_A_14.zip --profile projection
```

From PowerShell, check the inputs before launching. Use the mouse for touch and the separate panel for Home.

```powershell
$home = '.\tools\graphics\start_a14_home.ps1'
& $home -ProjectionLink -CheckOnly
& $home -ProjectionLink -SessionSec 900
```

To stop early, pass the run's printed `GR86_SERIAL_RPC_CONTROL_DIR` to `py -3.12 -B tools/graphics/gr86_serial_rpc.py --control-dir '<CONTROL_DIR>' --stop`. Wait for the launcher to release the shared slot before building or starting another run.

Set up automatic virtual pairing first, then move on to wireless projection. [Virtual pairing](VIRTUAL.md) · [Wireless CarPlay](CARPLAY.md)

## Next work

- Use existing authorized SSH access to your own head unit as a read-only reference. Compare service order, device enumeration, display routing, and radio roles to bring the emulator closer to the matching hardware revision.
- Move QNX rendering from software Vulkan to the host GPU and measure frame time and output. The Linux H.264 path also uses software decoding.
- Open the rendered **272 × 480** MIDDraw buffer in a separate cluster window. Verify orientation and crop against the stock **480 × 272 at 60 Hz** meter output.
- Prototype phone-side testing with vphone for wireless CarPlay and an Android emulator for wireless Android Auto. Validate Bluetooth and Wi-Fi first, then projection video, audio, and input. [vphone-windows](https://github.com/atomsprout/vphone-windows) · [Android Emulator](https://developer.android.com/studio/run/emulator)