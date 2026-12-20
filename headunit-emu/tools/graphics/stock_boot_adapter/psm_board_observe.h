#ifndef GR86_PSM_BOARD_OBSERVE_H
#define GR86_PSM_BOARD_OBSERVE_H

#include <stddef.h>
#include <string.h>

/* Passive A14 check only. The caller supplies the existing procfs image
 * allowlist label and a bounded, complete cmdline sample for that image.
 * Only static labels leave these helpers. No argv, PID or environment logs. */
#define GR86_PSM_BOARD_BYTES 512u

struct gr86_psm_board_entry {
    const char *image;
    const char *component;
    const char *variant;
    const char *command;
};

#define GR86_PSM_BASE "/usr/local/base/usr/bin/"
#define GR86_PSM_FAT "/dev/shmem/loaderfat/"
#define GR86_PSM_BUS " -d dlt -b 0 -a 172.16.21.3 -r 128"
#define GR86_PSM_SERVICE(img, component) \
    { img, component, "stock", img }, \
    { img, component, "absolute", GR86_PSM_BASE img }

/* Full command candidates, never prefixes. A variant identifies a spelling
 * only. Monitor registration, liveness and device readiness are independent. */
static const struct gr86_psm_board_entry gr86_psm_board_rows[] = {
    { "bus_proxy", "BusProxy", "stock", "bus_proxy -n vp0" GR86_PSM_BUS },
    { "bus_proxy", "BusProxy", "absolute", GR86_PSM_BASE "bus_proxy -n vp0" GR86_PSM_BUS },
    { "bus_proxy", "BusProxy", "virtio", "bus_proxy -n vt0" GR86_PSM_BUS },
    { "bus_proxy", "BusProxy", "virtio_abs", GR86_PSM_BASE "bus_proxy -n vt0" GR86_PSM_BUS },
    GR86_PSM_SERVICE("CANMID_UART", "CANMID_UART"),
    GR86_PSM_SERVICE("SlaveController", "SlaveController"),
    GR86_PSM_SERVICE("windowrouter", "WindowRouter"),
    GR86_PSM_SERVICE("stc", "stc"),
    { "MIDDraw", "MIDDraw", "stock", "gpuhighpri3" },
    { "MIDDraw", "MIDDraw", "absolute", GR86_PSM_BASE "gpuhighpri3" },
    { "MIDDraw", "MIDDraw", "direct", GR86_PSM_BASE "MIDDraw" },
    { "gpu_drv", "drm-intel-gp12-gvtg", "vmware", "gpu_drv" },
    { "gpu_drv", "drm-intel-gp12-gvtg", "vmware_abs", GR86_PSM_FAT "vmware/gpu_drv" },
    { "screen", "screen", "stock", "gpuhighpri1 -c /usr/lib/graphics/intel-drm/graphics.conf" },
    { "screen", "screen", "vmware", "gpuhighpri1 -c " GR86_PSM_FAT "vmware/graphics-dual.conf" },
    { "screen", "screen", "direct", "/sbin/screen -c " GR86_PSM_FAT "vmware/graphics-dual.conf" },
    { "io-audio", "io-audio", "stock", "io-audio -c /etc/system/config/audio/io-audio.conf" },
    { "io-audio", "io-audio", "es1370", "io-audio -c " GR86_PSM_FAT "audio/es1370.cfg" },
    { "io-audio", "io-audio", "es1370_abs", "/sbin/io-audio -c " GR86_PSM_FAT "audio/es1370.cfg" },
    { "io-audio", "io-audio", "hda_abs", "/sbin/io-audio -c " GR86_PSM_FAT "audio/hda.cfg" },
    { "io-pkt-v6-hc", "io-pkt-v6-hc", "stock", "io-pkt-v6-hc -dvdevpeer "
      "peer=/dev/qvm/guest_vm/p2p_1,bind=/dev/vp0,mac=a0b0c0d0e0f0,"
      "peer=/dev/qvm/guest_vm/p2p_2,bind=/dev/vp1,mac=a0b0c0d0e0ff "
      "-ptcpip pkt_typed_mem=below4G,num_tun_control_interface=0" },
    { "io-pkt-v6-hc", "io-pkt-v6-hc", "fhi", "io-pkt-v6-hc -ptcpip stacksize=8192" },
    { "devc-pty", "devc-pty", "stock", "devc-pty -n2" },
    { "devc-pty", "devc-pty", "fhi", "devc-pty" },
    { "pci-server", "pci-server", "stock", "pci-server --bus-scan-limit=2 --aspace-enable" },
    { "pci-server", "pci-server", "fhi", "pci-server --bus-scan-limit=0 --aspace-enable" },
    { "procnto-smp-instr", "procnto-smp-instr-safety", "fhi", "procnto-smp-instr -h" },
    { "procnto-smp-instr", "procnto-smp-instr-safety", "bare", "procnto-smp-instr" }
};

#undef GR86_PSM_SERVICE
#undef GR86_PSM_BUS
#undef GR86_PSM_FAT
#undef GR86_PSM_BASE

/* MAPDEBUG_BASE may return the executable or its stock launch name. */
static inline const struct gr86_psm_board_entry *gr86_psm_board_first(const char *image)
{
    size_t i;
    if (!image) return NULL;
    if (!strcmp(image, "gpuhighpri1")) image = "screen";
    if (!strcmp(image, "gpuhighpri3")) image = "MIDDraw";
    if (!strcmp(image, "WindowRouter")) image = "windowrouter";
    for (i = 0; i < sizeof(gr86_psm_board_rows) / sizeof(gr86_psm_board_rows[0]); ++i)
        if (!strcmp(image, gr86_psm_board_rows[i].image))
            return &gr86_psm_board_rows[i];
    return NULL;
}

static inline const char *gr86_psm_board_label(const char *image)
{
    const struct gr86_psm_board_entry *row = gr86_psm_board_first(image);
    return row ? row->component : NULL;
}

/* Call before altering the GPU prefix. Accept NUL-separated argv or the
 * exact joined pidin spelling. Treat a full buffer as possibly truncated.
 * The caller supplies n from read() or zero on error, never strlen(bytes). */
static inline const char *gr86_psm_board_variant(const char *image,
                                                const char *bytes, size_t n)
{
    size_t i, j;
    const struct gr86_psm_board_entry *first = gr86_psm_board_first(image);
    if (!first) return "other";
    if (!bytes || !n || n >= GR86_PSM_BOARD_BYTES) return "incomplete";
    if (bytes[n - 1] == '\0') --n;
    for (i = 0; i < sizeof(gr86_psm_board_rows) / sizeof(gr86_psm_board_rows[0]); ++i) {
        const struct gr86_psm_board_entry *row = &gr86_psm_board_rows[i];
        if (strcmp(first->image, row->image) || n != strlen(row->command)) continue;
        for (j = 0; j < n; ++j)
            if ((bytes[j] ? bytes[j] : ' ') != row->command[j]) break;
        if (j == n) return row->variant;
    }
    return "other";
}

#endif
