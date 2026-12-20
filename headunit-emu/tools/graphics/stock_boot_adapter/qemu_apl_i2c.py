"""Opt-in A14 I2C controllers. Only the isolated DSP trial adds a target."""

import re


# The stock OCP script addresses buses 4–6 at decimal slot 23. Bus 3 would
# be 22.3, but the four-controller build has no function zero for slot 22.
# Give it a separate enumerable slot with the same swizzle as the D3 probe.
_CONTROLLERS = (
    ("intel-apl-i2c-5ab2", "apl_i2c3", "0x13.0"),
    ("intel-apl-i2c-5ab4", "apl_i2c4", "0x17.0,multifunction=on"),
    ("intel-apl-i2c-5ab6", "apl_i2c5", "0x17.1"),
    ("intel-apl-i2c-5ab8", "apl_i2c6", "0x17.2"),
)


def append_apl_i2c(argv: list[str], *, dsp_log=None) -> None:
    """Append all four controllers once, rejecting conflicts before mutation.

    Only the paired runner's flat, single-bus PC command syntax is supported.
    The caller must not also select the separate meter-only I2C probe.
    """
    if dsp_log is not None and not re.fullmatch(
            r"/opt/out/qnx-linux-vmvga\.[a-z0-9_]{8}/dsp-metrics\.log", dsp_log):
        raise ValueError("invalid A14 DSP metrics destination")
    occupied = {0, 1, 0x13, 0x17}  # host bridge, PIIX and our two complete slots
    labels = {label for _, label, _ in _CONTROLLERS}
    automatic = 0
    for i, arg in enumerate(argv):
        option = "-" + arg.lstrip("-") if arg.startswith("-") else ""
        if option in ("-readconfig", "-set", "-global"):
            raise ValueError("unsupported indirect configuration on the A14 PCI board")
        if option not in ("-machine", "-M", "-device", "-drive", "-object",
                          "-chardev", "-audiodev", "-netdev", "-blockdev"):
            continue
        if i + 1 == len(argv) or argv[i + 1].startswith(("-", "{", "[")):
            raise ValueError("expected a flat A14 board option")
        fields = argv[i + 1].split(",")
        if option in ("-machine", "-M"):
            if fields[0] not in ("pc", "type=pc"):
                raise ValueError("APL I2C requires the paired i440FX PC machine")
            continue
        props = {}
        for field in fields:
            key, sep, value = field.partition("=")
            if sep and key in ("id", "addr", "bus", "driver", "if"):
                if key in props or not value:
                    raise ValueError("ambiguous A14 board option")
                props[key] = value
        if "id" in props:
            if props["id"] in labels:
                raise ValueError("duplicate A14 board label")
            labels.add(props["id"])
        if option == "-drive" and props.get("if") == "virtio":
            automatic += 1
        if option != "-device":
            continue
        if any(name.startswith("intel-apl-i2c-") for name in (fields[0], props.get("driver", ""))):
            raise ValueError("APL I2C controllers already present")
        if props.get("bus", "pci.0") != "pci.0":
            raise ValueError("unexpected bus on the single-bus A14 board")
        if "addr" not in props:
            # Conservatively count even the eMMC child as one auto PCI slot.
            automatic += 1
            continue
        # QEMU set_pci_devfn() parses both slot and function as hexadecimal.
        match = re.fullmatch(r"((?:0x)?[0-9a-f]+)(?:\.((?:0x)?[0-9a-f]+))?",
                             props["addr"], re.IGNORECASE)
        if not match:
            raise ValueError("invalid PCI address on A14 board")
        slot = int(match[1], 16)
        if slot > 31 or int(match[2] or "0", 16) > 7 or slot in occupied:
            raise ValueError("occupied or invalid PCI slot on A14 board")
        occupied.add(slot)

    # Existing auto devices must fit below the first added PCI function.
    if automatic > sum(slot not in occupied for slot in range(0x13)):
        raise ValueError("A14 automatic PCI layout reaches APL I2C slots")

    for model, label, addr in _CONTROLLERS:
        option = f",gr86-dsp-log={dsp_log}" if dsp_log and label == "apl_i2c3" else ""
        argv.extend(("-device", f"{model},id={label},addr={addr}{option}"))
