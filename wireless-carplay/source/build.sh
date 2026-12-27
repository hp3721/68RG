#!/bin/sh
# Build & verify target x86_64 binaries linked against TG1CMM160 glibc 2.24.
set -eu

HERE=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
ROOT=$(CDPATH= cd "${1:?extracted firmware root required}" && pwd -P)
OUT=${2:?output directory required}
TMP_LINK=$(mktemp -d)
trap 'rm -rf "$TMP_LINK"' EXIT

mkdir -p "$OUT"

# Verify pinned vehicle sysroot libraries (glibc 2.24 + libwcm 7.1.12)
LIBC="$ROOT/lib64/libc-2.24.so"
LIBDL="$ROOT/lib64/libdl-2.24.so"
LIBPTHREAD="$ROOT/lib64/libpthread-2.24.so"
LDLINUX="$ROOT/lib64/ld-2.24.so"
LIBWCM="$ROOT/usr/lib64/libwcm.so"

sha256sum -c - <<EOF
e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083  $LIBC
d6a69d6afdeec733ffdd1841a9b0cc7a015531de01b1f959505fec2430cd370e  $LIBDL
b17623f30a4ee2ac360071a55d9e4193490ff60ac27afee70adeb3c9558368ab  $LIBPTHREAD
25f31983e4edc22593d5bf30a1835a40eea5bb075f1e10079edc1761c1d69453  $LDLINUX
66a79069db2eadada3e5646a5fba23eff1d34a8472cad85bbaa02968f6822b9c  $LIBWCM
EOF

ln -s "$LIBC" "$TMP_LINK/libc.so.6"
ln -s "$LIBDL" "$TMP_LINK/libdl.so.2"
ln -s "$LIBPTHREAD" "$TMP_LINK/libpthread.so.0"
ln -s "$LDLINUX" "$TMP_LINK/ld-linux-x86-64.so.2"
ln -s "$LIBWCM" "$TMP_LINK/libwcm.so"

SCRT1=$(gcc -print-file-name=Scrt1.o)
CFLAGS="-m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fno-stack-protector"

echo "Building libcsr-nme-bridge.so ..."
gcc $CFLAGS -fPIC -fvisibility=hidden -shared -nostdlib \
    "$HERE/src/csr_nme_bridge.c" "$HERE/src/nme_lower_native.c" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    -Wl,-soname,libcsr-nme-bridge.so \
    -Wl,--version-script="$HERE/src/csr_nme_bridge.map" \
    "$TMP_LINK/libwcm.so" \
    "$TMP_LINK/libdl.so.2" \
    -Wl,--no-as-needed "$TMP_LINK/libpthread.so.0" -Wl,--as-needed \
    "$TMP_LINK/libc.so.6" \
    "$TMP_LINK/ld-linux-x86-64.so.2" \
    -o "$OUT/libcsr-nme-bridge.so"

echo "Building gr86-ap-owner ..."
gcc $CFLAGS -fPIE -pie -nostdlib "$SCRT1" \
    "$HERE/src/simple_ap_daemon.c" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    "$TMP_LINK/libc.so.6" \
    "$TMP_LINK/ld-linux-x86-64.so.2" \
    -o "$OUT/gr86-ap-owner"

echo "Building gr86-ap-cleanup ..."
gcc $CFLAGS -fPIE -pie -nostdlib "$SCRT1" \
    "$HERE/src/gr86_ap_cleanup.c" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    "$TMP_LINK/libc.so.6" \
    "$TMP_LINK/ld-linux-x86-64.so.2" \
    -o "$OUT/gr86-ap-cleanup"

echo "Building libgr86-carplay-receiver-owner.so.1 ..."
gcc $CFLAGS -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections -shared -nostdlib \
    "$HERE/receiver/receiver_interface.c" \
    "$HERE/receiver/receiver_owner.c" "$HERE/receiver/endpoint.c" "$TMP_LINK/libpthread.so.0" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,--gc-sections \
    -Wl,-soname,libgr86-carplay-receiver-owner.so.1 \
    -Wl,--version-script="$HERE/receiver/receiver_interface.exports" \
    "$TMP_LINK/libdl.so.2" \
    "$TMP_LINK/libc.so.6" \
    -o "$OUT/libgr86-carplay-receiver-owner.so.1"

echo "Building A14 receiver lifetime observer ..."
gcc $CFLAGS -fPIC -fvisibility=hidden -shared -nostdlib -ftls-model=initial-exec \
    "$HERE/receiver/receiver_lifetime.c" \
    "$HERE/receiver/media_lease_client.c" -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    "$TMP_LINK/libpthread.so.0" "$TMP_LINK/libdl.so.2" "$TMP_LINK/libc.so.6" \
    "$TMP_LINK/ld-linux-x86-64.so.2" -o "$OUT/libgr86-receiver-media.so"
chmod 0644 "$OUT/libgr86-receiver-media.so"
chmod 0755 "$OUT/gr86-ap-owner" "$OUT/gr86-ap-cleanup"
chmod 0644 "$OUT/libcsr-nme-bridge.so" "$OUT/libgr86-carplay-receiver-owner.so.1"

echo "Building SPNM readiness helper ..."
gcc $CFLAGS -fPIE -pie -nostdlib "$SCRT1" "$HERE/src/spnm_ready.c" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    "$TMP_LINK/libc.so.6" "$TMP_LINK/ld-linux-x86-64.so.2" -o "$OUT/spnm-ready"

echo "Building selected CarPlay owner ..."
CP="$HERE/carplay-session"
PROD="$HERE/carplay-production"
SEL="$HERE/selected"
IAP="$ROOT/lib64/libipod-iap2-interface.so"
SESSION="$ROOT/lib64/libipod-iap2-session.so"
sha256sum -c - <<EOF
aa682ccbbf833bacdbb0424533fff854a5acad5a1b703520d1d9da1ff1b402f6  $IAP
3924544edf5f054c824a9502435800c3cd9f088e445b9ec6f59c931850b4f501  $SESSION
EOF
gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIE -pie \
    -fstack-protector-strong -nostdlib "$SCRT1" -ffunction-sections -fdata-sections \
    -I"$SEL" -I"$PROD" -I"$CP" -I"$HERE/observe" \
    "$SEL/iap-client.c" "$SEL/iap-route-watch.c" "$SEL/iap-projection.c" \
    "$SEL/live_wifi_observer.c" "$SEL/live_wifi_credential.c" \
    "$CP/broker.c" "$CP/phone.c" "$CP/session.c" "$CP/peer.c" "$CP/wifi.c" \
    "$SEL/native_ap_selection.c" "$PROD/systemd_ready.c" \
    "$IAP" "$SESSION" "$LIBC" -Wl,-z,relro,-z,now,-z,noexecstack,--gc-sections \
    -Wl,--allow-shlib-undefined -o "$OUT/gr86-carplay-owner"

echo "Building physical player ..."
gcc $CFLAGS -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections -shared -nostdlib \
    -I"$CP" -I"$PROD" -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,--gc-sections \
    -Wl,--version-script="$PROD/exports.map" -Wl,-soname,libgr86-carplay-player-physical.so.1 \
    "$PROD/player.c" "$PROD/owner_capability.c" "$PROD/owner_readiness.c" \
    "$CP/registration.c" "$HERE/player/identification.c" "$SESSION" "$IAP" \
    "$TMP_LINK/libdl.so.2" "$LIBC" -o "$OUT/libgr86-carplay-player-physical.so.1"
chmod 0644 "$OUT/libgr86-carplay-player-physical.so.1"

echo "Building station recovery monitor"
gcc $CFLAGS -fPIE -pie -nostdlib "$SCRT1" "$HERE/recovery/watch.c" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    "$TMP_LINK/libc.so.6" "$TMP_LINK/ld-linux-x86-64.so.2" -o "$OUT/gr86-wlan-watch"
echo "Building stock UI, settings and session bridge"
gcc $CFLAGS -fPIC -fvisibility=hidden -shared -nostdlib \
    "$HERE/ui/worker.c" "$HERE/ui/consent.c" "$HERE/ui/handover.c" \
    -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack -Wl,-soname,libgr86-carplay-ui.so \
    "$TMP_LINK/libdl.so.2" "$TMP_LINK/libpthread.so.0" "$TMP_LINK/libc.so.6" \
    "$TMP_LINK/ld-linux-x86-64.so.2" -o "$OUT/libgr86-carplay-ui.so"
chmod 0644 "$OUT/libgr86-carplay-ui.so"
gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIC -fvisibility=hidden \
    -ffunction-sections -fdata-sections -fstack-protector-strong -shared -nostdlib \
    -Wl,-z,defs,-z,now,-z,relro,-z,noexecstack,--gc-sections \
    -Wl,-soname,libgr86_tel_shim.so -I"$CP" \
    "$HERE/observe"/iap-detection.c \
    "$CP/telephone.c" "$CP/peer.c" "$LIBDL" "$LIBPTHREAD" "$LIBC" \
    -o "$OUT/libgr86_tel_shim.so"
gcc -shared -nostdlib -fPIC -fvisibility=hidden -O2 \
    -Wall -Wextra -Werror -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
    "$PROD"/kmod_ready.c \
    "$LIBDL" "$LIBC" \
    -o "$OUT/libgr86-kmod-ready.so"
# Strict ELF & GLIBC <= 2.24 verification
python3 "$HERE/verify.py" "$OUT" "$HERE"
