import os
import re
import subprocess
import sys

if not __debug__:
    raise RuntimeError("ELF verification requires Python assertions")

out = sys.argv[1]
targets = [
    "libgr86-receiver-media.so",
    "libgr86-carplay-ui.so",
    "gr86-wlan-watch",
    "libgr86_tel_shim.so",
    "libgr86-kmod-ready.so",
    "spnm-ready",
    "libgr86-carplay-player-physical.so.1",
    "libcsr-nme-bridge.so",
    "gr86-ap-owner",
    "gr86-carplay-owner",
    "gr86-ap-cleanup",
    "libgr86-carplay-receiver-owner.so.1",
]
for name in targets:
    p = os.path.join(out, name)
    hdr = subprocess.check_output(["readelf", "-h", p], text=True)
    assert "Advanced Micro Devices X86-64" in hdr, f"Bad arch in {name}"
    dyn = subprocess.check_output(["readelf", "-dW", p], text=True)
    assert not re.search(r"RPATH|RUNPATH|TEXTREL", dyn), f"Forbidden dyn tag in {name}"
    ver = subprocess.check_output(["readelf", "--version-info", "-W", p], text=True)
    glibc_vers = [
        tuple(map(int, v.split("."))) for v in re.findall(r"GLIBC_([0-9.]+)", ver)
    ]
    bad = [v for v in glibc_vers if v > (2, 24)]
    assert not bad, f"{name} requires GLIBC > 2.24: {bad}"
    if name == "libcsr-nme-bridge.so":
        syms = subprocess.check_output(["nm", "-D", "--defined-only", p], text=True)
        assert (
            "PRCM_" not in syms
        ), f"Forbidden PRCM interposition exported in {name}:\n{syms}"
        map_path = os.path.join(sys.argv[2], "src", "csr_nme_bridge.map")
        map_txt = open(map_path, encoding="utf-8").read()
        global_blk = map_txt.split("global:", 1)[1].split("local:", 1)[0]
        expected_syms = {
            s.strip() for s in global_blk.replace("\n", " ").split(";") if s.strip()
        }
        defined_t = {
            parts[2].split("@@")[0]
            for line in syms.splitlines()
            for parts in [line.split()]
            if len(parts) == 3 and parts[1] == "T"
        }
        missing_syms = expected_syms - defined_t
        extra_syms = defined_t - expected_syms
        assert (
            not missing_syms and not extra_syms
        ), f"Export mismatch vs csr_nme_bridge.map: missing={sorted(missing_syms)} extra={sorted(extra_syms)}"
    print(
        f"VERIFIED {name}: max_glibc={max(glibc_vers) if glibc_vers else 'none'} size={os.path.getsize(p)} bytes"
    )
