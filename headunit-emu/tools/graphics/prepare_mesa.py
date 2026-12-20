"""Stage pinned Debian Stretch Mesa dependencies for the isolated A14 VM only."""
from hashlib import sha256
from pathlib import Path
import lzma
import subprocess
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "tmp/graphics-deps"
BASE = "https://archive.debian.org/debian/"
INDEX = "dists/stretch/main/binary-amd64/Packages.xz"
INDEX_SHA256 = "d69e03115a531a5044dcfb5b43dd24630e10347916d05e2b9dafd7cfe9dc321c"
TARGETS = (
    "libllvm3.9", "libsensors4", "libdrm-nouveau2", "libdrm-radeon1",
    "libdrm-amdgpu1", "libelf1", "libedit2", "libtinfo5", "libxml2",
    "libgl1-mesa-dri", "libegl1-mesa", "libgles2-mesa", "libgbm1",
    "libglapi-mesa", "strace",
    "libx11-xcb1", "libx11-6", "libxcb-dri2-0", "libxcb-xfixes0",
    "libxcb1", "libxcb-dri3-0", "libxcb-present0", "libxcb-sync1",
    "libxshmfence1", "libxau6", "libxdmcp6",
)


def fetch(relative, target, expected=None):
    if target.exists():
        data = target.read_bytes()
    else:
        with urlopen(BASE + relative, timeout=60) as response:
            data = response.read()
        target.write_bytes(data)
    digest = sha256(data).hexdigest()
    if expected and digest != expected:
        raise ValueError(f"Archive hash mismatch for {target.name}")
    return data, digest


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    index, index_hash = fetch(INDEX, OUT / "Packages.xz", INDEX_SHA256)
    print(f"Archive index sha256={index_hash}")
    entries = {}
    for paragraph in lzma.decompress(index).decode().split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ": " in line:
                key, value = line.split(": ", 1)
                fields[key] = value
        if fields.get("Package") in TARGETS and fields.get("Architecture") == "amd64":
            name = fields["Package"]
            if name in entries:
                raise ValueError(f"Multiple archive candidates for {name}")
            entries[name] = fields
    if set(entries) != set(TARGETS):
        raise ValueError(f"Missing archived packages: {sorted(set(TARGETS)-set(entries))}")
    stage = OUT / "stage"
    for name in TARGETS:
        item = entries[name]
        package = OUT / Path(item["Filename"]).name
        _, digest = fetch(item["Filename"], package, item["SHA256"])
        subprocess.run(["dpkg-deb", "-x", str(package), str(stage)], check=True)
        print(f"{name} version={item['Version']} sha256={digest}")


if __name__ == "__main__":
    main()
