#!/bin/sh
# Offline / QNX7 reproducible build script for GR86 WFD dual-display proxy v42.
# Targets QNX Neutrino 7.0 x86_64 (matching tools/graphics/build_qnx_wfd_trace.sh).
# Host mock/unit-test verification builds via GCC in dual_wfd_audit_v42.py.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../../.." && pwd)"
OUT_SO="${1:-${REPO_ROOT}/tmp/home-hmi/libgr86_dual_wfd_screen_proxy_v42.so}"

mkdir -p "$(dirname -- "${OUT_SO}")"

if command -v qcc >/dev/null 2>&1; then
    qcc -Vgcc_ntox86_64 -shared -fPIC -O2 -Wall -Wextra -Werror \
        -Wl,-z,now \
        -o "${OUT_SO}" \
        "${SCRIPT_DIR}/qnx_dual_wfd_screen_proxy_v42.c"
    echo "Built QNX7 shared object: ${OUT_SO}"
elif command -v x86_64-pc-nto-qnx7.0.0-gcc >/dev/null 2>&1; then
    x86_64-pc-nto-qnx7.0.0-gcc -shared -fPIC -O2 -Wall -Wextra -Werror \
        -Wl,-z,now \
        -o "${OUT_SO}" \
        "${SCRIPT_DIR}/qnx_dual_wfd_screen_proxy_v42.c"
    echo "Built QNX7 shared object: ${OUT_SO}"
else
    echo "ERROR: Neither qcc nor x86_64-pc-nto-qnx7.0.0-gcc is installed in this environment." >&2
    exit 2
fi
