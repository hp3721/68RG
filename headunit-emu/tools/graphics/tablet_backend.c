/* Isolated QEMU USB tablet reader. The stock A14 Linux image has USB core and
 * xHCI modules but no usbhid module, so consume its virtual HID report through
 * usbfs instead of changing the stock kernel or filesystem. */
#define _GNU_SOURCE
#include "tablet_backend.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int tablet_fd = -1;
static int last_left;

static int read_num(const char *directory, const char *field, int base)
{
    char path[256], value[32];
    if (snprintf(path, sizeof path, "%s/%s", directory, field) >= (int)sizeof path)
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t length = read(fd, value, sizeof value - 1);
    close(fd);
    if (length <= 0) return -1;
    value[length] = 0;
    char *end;
    long number = strtol(value, &end, base);
    if (end == value || number < 0 || number > 65535) return -1;
    return (int)number;
}

static int open_tablet(int quiet)
{
    DIR *devices = opendir("/sys/bus/usb/devices");
    if (!devices) {
        int error = errno;
        perror("GR86 QEMU tablet sysfs");
        errno = error;
        return -1;
    }
    int error = ENODEV;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(devices);
        if (!entry) {
            if (errno) error = errno;
            break;
        }
        char directory[256], path[64];
        if (snprintf(directory, sizeof directory, "/sys/bus/usb/devices/%s",
                     entry->d_name) >= (int)sizeof directory) continue;
        if (read_num(directory, "idVendor", 16) != 0x0627 ||
            read_num(directory, "idProduct", 16) != 0x0001) continue;
        int bus = read_num(directory, "busnum", 10);
        int device = read_num(directory, "devnum", 10);
        if (bus < 1 || device < 1 || bus > 999 || device > 999) {
            error = EIO;
            continue;
        }
        if (snprintf(path, sizeof path, "/dev/bus/usb/%03d/%03d", bus, device)
            >= (int)sizeof path) continue;
        int fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            error = errno;
            perror("GR86 QEMU tablet usbfs open");
            continue;
        }
        unsigned int interface = 0;
        if (ioctl(fd, USBDEVFS_CLAIMINTERFACE, &interface) < 0) {
            error = errno;
            perror("GR86 QEMU tablet claim"); close(fd); continue;
        }
        tablet_fd = fd;
        last_left = 0;
        closedir(devices);
        fprintf(stderr, "GR86 QEMU tablet ready path=%s\n", path);
        return 0;
    }
    closedir(devices);
    if (!quiet) fprintf(stderr, "GR86 QEMU tablet unavailable: %s\n", strerror(error));
    errno = error;
    return -1;
}

int gr86_tablet_open(void)
{
    return open_tablet(0);
}

/* xHCI module loading completes before USB enumeration. Listen before
 * scanning so an add event cannot be lost between the scan and the wait.
 * The service's existing TimeoutStartSec bounds startup. Never announce
 * a working seat until we have actually claimed the QEMU HID interface. */
int gr86_tablet_wait(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    struct sockaddr_nl address = { .nl_family = AF_NETLINK, .nl_groups = 1 };
    if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof address) < 0) {
        if (fd >= 0) close(fd);
        return gr86_tablet_open();
    }
    int result;
    while ((result = open_tablet(1)) < 0) {
        if (errno != ENODEV && errno != ENOENT && errno != EIO &&
            errno != EINVAL && errno != ENXIO) break;
        for (;;) {
            char data[4096];
            struct sockaddr_nl sender = {0};
            socklen_t len = sizeof sender;
            ssize_t n = recvfrom(fd, data, sizeof data, 0,
                                 (struct sockaddr *)&sender, &len);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == ENOBUFS) break; /* Rescan after dropped events. */
                goto done;
            }
            if (sender.nl_pid == 0 &&
                memmem(data, (size_t)n, "SUBSYSTEM=usb", sizeof "SUBSYSTEM=usb"))
                break;
        }
    }
done:
    {
        int saved = errno;
        close(fd);
        errno = saved;
    }
    return result;
}

enum gr86_tablet_state gr86_tablet_read(int *x, int *y)
{
    if (tablet_fd < 0) return GR86_TABLET_LOST;
    unsigned char report[8] = {0};
    struct usbdevfs_ctrltransfer request = {
        .bRequestType = 0xa1, /* HID class, device to host, interface */
        .bRequest = 0x01,     /* GET_REPORT */
        .wValue = 0x0100,     /* input report, ID zero */
        .wIndex = 0,
        .wLength = sizeof report,
        .timeout = 25,
        .data = report,
    };
    int length = ioctl(tablet_fd, USBDEVFS_CONTROL, &request);
    if (length != 6) {
        static int failures;
        int error = length < 0 ? errno : 0;
        if (failures < 3) {
            ++failures;
            fprintf(stderr, "GR86 QEMU tablet report length=%d errno=%d\n",
                    length, error);
        }
        if (error == ENODEV || error == ENXIO || error == ESHUTDOWN || error == EBADF)
            return GR86_TABLET_LOST;
        return GR86_TABLET_RETRY;
    }
    int raw_x = report[1] | (report[2] << 8);
    int raw_y = report[3] | (report[4] << 8);
    if (raw_x > 32767 || raw_y > 32767) return GR86_TABLET_RETRY;
    int left = report[0] & 1;
    *x = raw_x * (getenv("GR86_QEMU_CROP_LEFT") ? 799 : 1599) / 32767;
    *y = raw_y * 479 / 32767;
    enum gr86_tablet_state state = left ?
        (last_left ? GR86_TABLET_HELD : GR86_TABLET_DOWN) :
        (last_left ? GR86_TABLET_UP : GR86_TABLET_IDLE);
    last_left = left;
    return state;
}

int gr86_tablet_poll(int *x, int *y, int *pressed)
{
    enum gr86_tablet_state state = gr86_tablet_read(x, y);
    if (state <= GR86_TABLET_RETRY) return 0;
    *pressed = state == GR86_TABLET_DOWN;
    return 1;
}

void gr86_tablet_close(void)
{
    if (tablet_fd >= 0) close(tablet_fd);
    tablet_fd = -1;
    last_left = 0;
}
