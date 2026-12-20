"""Stage emulator-only CarPlay software-video inputs for a combined A14 guest.

The stock A14 root is never modified. The output is a new directory below
GR86/tmp that a future opt-in QEMU initramfs may include read-only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from prepare_software_config import derive


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "tmp/graphics-deps/video-software"
LIBRARIES = (
    "libavcodec.so.57",
    "libavfilter.so.6",
    "libavformat.so.57",
    "libavutil.so.55",
    "libswresample.so.2",
    "libswscale.so.4",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        help="new directory below GR86/tmp for this run")
    args = parser.parse_args()
    stock = SOURCE / "carplay-stock.cfg"
    plugin = SOURCE / "stage/usr/lib/x86_64-linux-gnu/gstreamer-1.0/libgstlibav.so"
    libraries = {name: SOURCE / "minimal24/lib" / name for name in LIBRARIES}
    for path in (stock, plugin, *libraries.values()):
        if not path.is_file() or not path.stat().st_size:
            raise FileNotFoundError(path)
    config = derive(stock.read_bytes())  # Exact stock A14 hash and one-line substitution.

    if args.output_dir is None:
        stage = Path(tempfile.mkdtemp(prefix="combined-video-", dir=ROOT / "tmp"))
    else:
        stage = args.output_dir.resolve()
        if ROOT.joinpath("tmp").resolve() not in stage.parents:
            parser.error("--output-dir must be a new directory below GR86/tmp")
        stage.mkdir()
    libs_out = stage / "video-libs"
    plugins_out = stage / "video-plugins"
    libs_out.mkdir()
    plugins_out.mkdir()
    (stage / "carplay-software.cfg").write_bytes(config)
    shutil.copyfile(plugin, plugins_out / plugin.name)
    for name, source in libraries.items():
        shutil.copyfile(source, libs_out / name)

    entries = {
        str(path.relative_to(stage)).replace("\\", "/"): digest(path)
        for path in sorted(stage.rglob("*")) if path.is_file()
    }
    (stage / "manifest.json").write_text(
        json.dumps({"purpose": "isolated A14 guest video", "sha256": entries}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"GR86 combined video stage={stage.relative_to(ROOT)} files={len(entries)}")


if __name__ == "__main__":
    main()
