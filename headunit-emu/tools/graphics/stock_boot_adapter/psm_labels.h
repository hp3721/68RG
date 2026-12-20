#ifndef GR86_PSM_LABELS_H
#define GR86_PSM_LABELS_H

#include <stddef.h>
#include <string.h>

/* Linux host extraction of the A14 QNX libPSM_Manifest.so, inode 16687.
 * SHA-256 5b60c1d651d921a08f02c6a6726f9453cb2cf58ff894984ad3cfe1f17d1db099
 * Component names only, sorted as in PSM's lookup tree. No argv or PID. */
static const char *const psm_labels[] = {
    "AnimationManager", "BusProxy", "ButtonDispatcher", "ButtonPublisherForFHI",
    "CANMID_UART", "DeviceService", "LPDM", "LocSNS", "MIDDraw", "MeterCore",
    "MeterService", "PDMD", "PRCM", "RoutingAdapterAMP", "ServiceBus",
    "ServiceManager", "SlaveController", "TimeManager", "WDP", "WindowRouter",
    "acn", "cam", "cidlog", "devb-sdmmc", "devc-metermid", "devc-pty",
    "devc-uartmid", "drl", "drm-intel-gp12-gvtg", "druf", "exfm", "hdcpm",
    "hv_soft_vup", "i2c-3", "i2c-4", "i2c-5", "i2c-6", "i2cmid", "inetd",
    "io-audio", "io-pkt-v6-hc", "ipu4", "ivi.app_srv_diag.du", "mTouch", "mdp",
    "mount_ifs-basefs", "mount_ifs-early", "mqueue", "nfctouch", "ntpd",
    "pci-server", "pfs_backup", "pfs_sync_backup", "pipe", "pps", "pps-hvslogif",
    "procnto-smp-instr-safety", "qnx_soft_vup", "screen", "sinf", "smmuman",
    "spi-master", "stateMonitor", "stc", "system_setting", "tmd", "uart-0",
    "uart-2", "uart-3", "vsi", "xm_uartbridge"
};

/* A14 psm 0x8cc3 logs this SLOG2 format just before restart dispatch.
 * Return only a pointer from the table. The command field is never copied. */
static inline const char *gr86_psm_restart_label(const char *line)
{
    static const char prefix[] = "Restart own process, name: ";
    static const char separator[] = ", command: ";
    const char *name, *end;
    size_t i, length;

    if (!line || !(name = strstr(line, prefix)))
        return NULL;
    name += sizeof(prefix) - 1;
    end = strchr(name, ',');
    if (!end || strncmp(end, separator, sizeof(separator) - 1) != 0)
        return NULL;
    length = (size_t)(end - name);
    for (i = 0; i < sizeof(psm_labels) / sizeof(psm_labels[0]); ++i) {
        const char *label = psm_labels[i];
        if (length == strlen(label) && memcmp(name, label, length) == 0)
            return label;
    }
    return NULL;
}

#endif
