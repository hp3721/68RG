"""Prepare or reverse a standalone CarPlay voice feature experiment on a lab copy."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess


# Fingerprint the two participating libraries as well as the actual config.
# These hashes identify a component set, not a vehicle or complete firmware.
COMPONENTS = {
    ("a2a45e0037bf31e5414c0d6007becf07e60ec7035bb7f25bf7b0df8c63abbd03",
     "7cd2a0b9526f93d8d21a19493b813365138d98289790f3c74f1b8fa25b5eb3b1"): "A12",
    ("20b4c928800c081a3b0a25312bcb345400be0a5f084c13e72419a3ba11c9c2ff",
     "b19bc7d3a0a33eeb8b54f35b5b0fb7e1c45e9ef0ae0608588f38bf3ffac9bb90"): "A14",
}
ORIGINAL = "043cfd6ca1f3be0abfc6b83d03a4fbacb3b6d2eb95ed4aa24d6aad9d83a19729"
EXPERIMENT = "8f31dafcfa992f1a81de77390ede1d24b077b2d740c4ab8fbe172e7419c18bce"
ADDITION = b"extended-features-0".ljust(40) + b"vocoderInfo\n"

# QEMU only. These providers come from the stock A14 filesystem. No radio or
# device access is available. Dropping the vehicle adapter is unsuitable in-car.
BENCH_ADAPTERS = {
    b'plugins-1': (b'libcarplay_composite.so', b'libcarplay-test-control.so'),
    b'IVideoOutAdapter': (b'CCarplayAccessorVideoOut', b'GstreamerVideoOut'),
    b'IAudioOutAdapter': (b'CCarplayAccessorAudioOut', b'AlsaAudioOut'),
    b'IAudioInAdapter': (b'CCarplayAccessorAudioIn', b'AlsaAudioIn'),
    b'IInputAdapter-1': (b'CCarplayAccessorInputAdapter', None),
    b'IControlAdapter': (b'CCarplayAccessorControlAdapter', b'TestControlAdapter'),
    b'ICarPlayDeviceAdapter': (b'CCarplayAccessorDeviceAdapter', b'TestCarPlayDeviceAdapter'),
}


def discovery_profile(stock):
    """Use native ALSA/GStreamer and the ADIT test controller in the guest."""
    lines = transform(stock).splitlines(keepends=True)
    for key, (old, new) in BENCH_ADAPTERS.items():
        i, = [i for i, line in enumerate(lines) if line.split() == [key, old]]
        lines[i] = lines[i].replace(old, new) if new else b'#' + lines[i]
    return b''.join(lines)


def transform(data, reverse=False):
    """Return a new byte string only for an exact, known input."""
    before, after = (EXPERIMENT, ORIGINAL) if reverse else (ORIGINAL, EXPERIMENT)
    if sha256(data).hexdigest() != before:
        raise ValueError("Unexpected input configuration or delta already applied")
    lines = data.splitlines(keepends=True)
    if reverse:
        lines.remove(ADDITION)
    else:
        anchor, = [i for i, line in enumerate(lines)
                   if line.startswith(b"#extended-features-1 ") and b"vocoderInfo" in line]
        lines.insert(anchor + 1, ADDITION)
    result = b"".join(lines)
    if sha256(result).hexdigest() != after:
        raise ValueError("Unexpected output configuration")
    return result


def load_image(image):
    seven = shutil.which("7z") or str(Path(os.environ.get("ProgramFiles", "C:/Program Files"))
                                       / "7-Zip" / "7z.exe")

    def member(name):
        return subprocess.check_output([seven, "x", "-so", str(image.resolve()),
                                        name.replace("/", os.sep)])

    pair = tuple(sha256(member(name)).hexdigest() for name in
                 ("lib64/libcarplay-plugin.so", "lib64/libcarplay-plugin-core.so"))
    if pair not in COMPONENTS:
        raise ValueError("Unrecognized CarPlay libraries")
    return COMPONENTS[pair], member("etc/pfcfg/carplay.cfg")


def prepare(image, output, reverse=None):
    version, stock = load_image(image)
    candidate = transform(stock)
    if reverse is not None:
        candidate = transform(reverse.read_bytes(), reverse=True)
        if candidate != stock:
            raise ValueError("Restored file differs from the supplied image")
    with output.open("xb") as dest:
        dest.write(candidate)
    return version, sha256(candidate).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Unmodified Linux_rfs.img")
    parser.add_argument("output", type=Path, help="New file for offline comparison")
    parser.add_argument("--reverse", type=Path, metavar="CANDIDATE",
                        help="Verify and reverse a previously generated lab file")
    args = parser.parse_args()
    try:
        version, digest = prepare(args.image, args.output, args.reverse)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    print(f"{version} components, SHA-256 {digest}")
    print("Standalone lab file only. No wireless session was established.")


if __name__ == "__main__":
    main()
