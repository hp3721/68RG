#!/bin/sh
# Run from the GR86 root. The caller owns a fresh workspace output directory.
set -eu
stage=$1
case "$(realpath "$stage")" in "$PWD"/tmp/*) ;; *) exit 2 ;; esac
test -d "$stage" && test ! -e "$stage/gr86-compositor"
export TMPDIR="$stage"
protocol=/usr/share/wayland-protocols/unstable/fullscreen-shell/fullscreen-shell-unstable-v1.xml
wayland-scanner server-header "$protocol" "$stage/fullscreen-shell.h"
wayland-scanner private-code "$protocol" "$stage/fullscreen-shell.c"
gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIE -pie -nostdlib -DGR86_WITH_PANEL_KEYBOARD \
    "$(gcc -print-file-name=Scrt1.o)" -I"$stage" \
    tools/graphics/mini_compositor.c tools/graphics/vga_backend.c \
    tools/graphics/ps2_backend.c tools/graphics/tablet_backend.c \
    tools/graphics/panel_keyboard.c \
    "$stage/fullscreen-shell.c" -Wl,--allow-shlib-undefined \
    -Ltmp/a14/disassembly -l:5119-libwayland-server.so.0.1.0-8b3cd1164a.elf \
    -Ltmp/broker-libs -l:libc-2.24.so -o "$stage/gr86-compositor"
