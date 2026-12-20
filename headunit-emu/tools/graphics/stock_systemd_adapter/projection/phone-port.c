/* One fixed exchange on a disposable QEMU PCI UART. No phone or session. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

struct port {
    const char *line, *node, *sysdev, *bus, *vendor, *device, *numbers;
    unsigned int minor_no;
};

#define TTY(n) "/sys/class/tty/ttyS" #n
#define PORT(n, m) { #n, "/dev/ttyS" #n, TTY(n) "/dev", TTY(n) "/device/subsystem", \
                     TTY(n) "/device/vendor", TTY(n) "/device/device", "4:" #m "\n", m }
static const struct port ports[] = { PORT(2, 66), PORT(3, 67) };

static int64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int remaining(int64_t end)
{
    int64_t now = now_ms();
    return now < 0 || now >= end ? 0 : (int)(end - now);
}

/* procfs and these sysfs attributes each expose one short complete line. */
static bool read_line(const char *path, char *buf, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, size);
    close(fd);
    if (n <= 0 || (size_t)n >= size || buf[n - 1] != '\n' ||
        memchr(buf, 0, (size_t)n) || memchr(buf, '\n', (size_t)n - 1)) return false;
    buf[n] = 0;
    return true;
}

enum mode { DISABLED, DIAGNOSTIC, LOCAL, PAIRED };
static enum mode enabled(void)
{
    char cmdline[4096], *save = NULL;
    const char prefix[] = "gr86.phone_";
    if (!read_line("/proc/cmdline", cmdline, sizeof(cmdline))) return DISABLED;
    enum mode found = DISABLED;
    for (char *p = strtok_r(cmdline, " \t\n", &save); p; p = strtok_r(NULL, " \t\n", &save)) {
        if (strncmp(p, prefix, sizeof(prefix) - 1)) continue;
        if (found != DISABLED) return DISABLED;
#ifdef GR86_PHONE_LINK
        if (!strcmp(p, "gr86.phone_link_check=local")) found = LOCAL;
        else if (!strcmp(p, "gr86.phone_link_check=paired")) found = PAIRED;
        else return DISABLED;
#else
        if (strcmp(p, "gr86.phone_port_check=1")) return DISABLED;
        found = DIAGNOSTIC;
#endif
    }
    return found;
}

static bool attribute(const char *path, const char *expected)
{
    char value[32];
    return read_line(path, value, sizeof(value)) && !strcmp(value, expected);
}

static bool pci_serial(const struct port *p)
{
    char bus[PATH_MAX];
    return realpath(p->bus, bus) && !strcmp(bus, "/sys/bus/pci") &&
           attribute(p->vendor, "0x1b36\n") && attribute(p->device, "0x0002\n");
}

static bool matching_node(int fd, const struct port *p)
{
    struct stat st;
    /* The pinned x86-64 guest libc predates the public fstat symbol
     * referenced by current build headers. Use its native Linux ABI. */
    return syscall(SYS_fstat, fd, &st) == 0 && S_ISCHR(st.st_mode) &&
           major(st.st_rdev) == 4 && minor(st.st_rdev) == p->minor_no &&
           attribute(p->sysdev, p->numbers);
}

/* O_PATH pins the exact inode without opening its device driver. Reopen
 * only the verified character device, even if its name is replaced. */
static int open_port(const struct port *p)
{
    int pin = open(p->node, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (pin < 0) return -1;
    int fd = -1;
    if (matching_node(pin, p) && pci_serial(p)) {
        char path[48];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", pin);
        fd = open(path, O_RDWR | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (fd >= 0 && (!matching_node(fd, p) || !pci_serial(p))) {
            close(fd);
            fd = -1;
        }
    }
    close(pin);
    return fd;
}

static bool configure(int fd, struct termios *saved)
{
    int discipline = -1;
    if (ioctl(fd, TIOCGETD, &discipline) || discipline != 0 ||
        ioctl(fd, TIOCEXCL) || tcgetattr(fd, saved)) return false;
    struct termios raw = *saved;
    cfmakeraw(&raw);
    raw.c_cflag &= ~(CSTOPB | PARENB | CRTSCTS | CSIZE);
    raw.c_cflag |= CS8 | CLOCAL | CREAD;
    raw.c_iflag &= ~(IXON | IXOFF | IXANY);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    return !cfsetispeed(&raw, B115200) && !cfsetospeed(&raw, B115200) &&
           !tcsetattr(fd, TCSANOW, &raw);
}

#ifdef GR86_PHONE_LINK
extern const char *phone_link_check(int fd, bool paired);
#else
static const char *transfer(int fd, const char *text, bool sending, int64_t end)
{
    size_t left = strlen(text);
    while (left) {
        struct pollfd pfd = { .fd = fd, .events = sending ? POLLOUT | POLLIN : POLLIN };
        int budget = remaining(end);
        if (!budget) return "timeout";
        int rc = poll(&pfd, 1, budget);
        if (rc < 0 && errno == EINTR) continue;
        if (rc == 0 || !remaining(end)) return "timeout";
        if (rc < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return "io";
        if (sending && (pfd.revents & POLLIN)) return "unexpected";
        char buf[64];
        ssize_t n = sending ? write(fd, text, left) : read(fd, buf, sizeof(buf));
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (n <= 0) return "io";
        if ((size_t)n > left || (!sending && memcmp(buf, text, (size_t)n))) return "unexpected";
        text += n;
        left -= (size_t)n;
    }
    return NULL;
}

static const char *exchange(int fd, int64_t end)
{
    const char *state = transfer(fd, "GR86-PORT-HELLO\n", true, end);
    if (!state) state = transfer(fd, "GR86-PORT-READY\n", false, end);
    if (!state) state = transfer(fd, "GR86-PORT-DONE\n", true, end);
    if (state) return state;
    /* tcdrain has no deadline. Wait for the driver queue without blocking. */
    for (;;) {
        int pending, budget = remaining(end);
        if (!budget) return "timeout";
        if (ioctl(fd, TIOCOUTQ, &pending)) return "io";
        if (!pending) return "confirmed";
        if (poll(NULL, 0, budget < 5 ? budget : 5) < 0 && errno != EINTR) return "io";
    }
}

#endif

static const char *check(const char **line, enum mode mode)
{
    int64_t start = now_ms();
    if (start < 0) return "clock";
    const struct port *chosen = NULL;
    int fd = -1;
    /* Allow time for serial registration and creation of the matching node. */
    for (;;) {
        bool two = pci_serial(&ports[0]), three = pci_serial(&ports[1]);
        if (two && three) return "ambiguous";
        const struct port *candidate = two ? &ports[0] : three ? &ports[1] : NULL;
        if (chosen && candidate != chosen) return "changed";
        if (candidate) {
            chosen = candidate;
            *line = chosen->line;
            fd = open_port(chosen);
            if (fd >= 0) break;
        }
        int budget = remaining(start + 5000);
        if (!budget) return chosen ? "unavailable" : "absent";
        if (poll(NULL, 0, budget < 100 ? budget : 100) < 0 && errno != EINTR) return "io";
    }
    struct termios saved;
    const char *state = "configure";
    if (pci_serial(&ports[0]) != (chosen == &ports[0]) ||
        pci_serial(&ports[1]) != (chosen == &ports[1])) {
        state = "changed";
    } else if (configure(fd, &saved)) {
#ifdef GR86_PHONE_LINK
        state = phone_link_check(fd, mode == PAIRED);
#else
        (void)mode;
        state = exchange(fd, start + 15000);
#endif
        if (tcsetattr(fd, TCSANOW, &saved)) state = "restore";
    }
    close(fd);
    return state;
}

int main(void)
{
    enum mode mode = enabled();
    if (mode == DISABLED) return 0;
    const char *line = "unknown";
    const char *state = check(&line, mode);
#ifdef GR86_PHONE_LINK
    printf("GR86_PHONE_LINK scope=%s state=%s line=%s\n",
           mode == PAIRED ? "paired" : "local", state, line);
    return strcmp(state, mode == PAIRED ? "first_request" : "link_ack") != 0;
#else
    printf("GR86_PHONE_PORT state=%s line=%s\n", state, line);
    return strcmp(state, "confirmed") != 0;
#endif
}
