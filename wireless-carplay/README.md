# Wireless CarPlay

> **WARNING:** DO NOT RUN THIS ON A REAL HEADUNIT IF YOU DO NOT KNOW WHAT YOU ARE DOING.

This is slopped together and has not been tested on any car but my own. The most useful part of this is probably not the Wireless Carplay integration, but the work done to get SoftAP working on the builtin CSR6030 wireless chip (reusable for Wireless Android Auto). I will most likly publish a cleaned up version with fixes some time as I intend on using Wireless Carplay myself. 

Requires matching factory file hashes and the `/dev/vda` root slot. Also changes USB module startup order and enables WLAN fault recovery. AP mode interrupts station Wi-Fi. Wireless audio, USB handoff and shared device settings still need physical testing.

1. **Build** on x86-64 Linux with GCC, binutils, libc development headers and Python 3.10+. Run `python3 build.py /path/to/extracted-firmware-root`.
2. **Install** while parked. Extract `build/wireless-carplay.tar.gz` into a private root-owned directory on the head unit. From the extracted folder, run `sh install.sh check` then `sh install.sh install` as root. Restart manually after install (hold volume button for 10 seconds). Wireless activates on each verified boot.
3. **Remove** using the same package. Run `sh install.sh disable`, restart, run `sh uninstall.sh`, then restart again. Settings and runtime data remain on `/data`.
