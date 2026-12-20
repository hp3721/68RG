# Build the A14 guest inputs

Use the original TG1CMM A14 release ZIP. The builder verifies the archive, firmware slices, and SDK inputs against their pinned hashes. [Firmware manifest](inputs.json) · [QNX helper manifest](helper.json)

## QNX SDP 7.0

The reference build uses the third-party image `cerroy/qnx700:1.0`. If licensed to use its SDK contents, pull it into the Docker engine shared with WSL. [Docker Hub](https://hub.docker.com/r/cerroy/qnx700/tags)

```bash
docker pull --platform linux/amd64 cerroy/qnx700:1.0
```

For a local SDK image, install QNX SDP 7.0 with QNX Software Center and pass its tag with `--sdk-image`. The container needs `/opt/qnx700/qnxsdp-env.sh`, the x86-64 target, `qcc`, `q++`, Screen, and the matching VMware graphics and audio drivers. [QNX Software Center](https://www.qnx.com/developers/docs/qsc/com.qnx.doc.qsc.inst_larg_org/topic/create_headless_installation_linux_macos.html)

## Build from WSL

```bash
cd /mnt/c/GR86
python3 -B images/prepare.py --zip US/rb_update_2025_GR86_HU_A_14.zip --profile projection
```

Use `--stock-only` to verify and extract firmware inputs first. The build fetches the pinned OpenWFD headers and Debian graphics dependencies. Supply an existing header mirror with `--local-openwfd`. [OpenWFD revision](https://github.com/Robin329/OpenWFD/tree/511d94802d64c5159e9d1f9e2ba709e946ad4a61)

Repeat the same command to resume. Stage records live in `tmp/a14-home/stages/`. Use a fresh extraction if the sources, SDK, or release change. For basic Home with the switch panel, build `--profile panel` and launch without `-ProjectionLink`. [Launch guide](../README.md)
