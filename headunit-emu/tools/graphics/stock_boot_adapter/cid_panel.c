/* Emulator only, loaded by the private A14 ButtonPublisherForFHI wrapper.
 * Keep the stock open, parser, edge history, EXFM gate and both deliveries.
 * The launch environment must provide an isolated virtual /dev/ser8. Do not
 * deploy this adapter on a target board. No forwarding to a physical UART.
 */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNXNTO__
#include <devctl.h>
#elif !defined(GR86_CID_FIXTURE)
#error This adapter is only for the isolated QNX guest or the offline stub test.
#endif

enum {
    CID_RECV = 0x40080584,
    CID_SIZE = 100,
    CID_BODY = 35,
    CID_RETURN = 0x887c, /* instruction following the call at A14 +0x8877 */
    CID_BUFFER = 0x2140e0,
    ESW_HOME = 0x2000,        /* publisher row 11 */
    ESW_SEEKS = 0x0400 | 0x0200, /* rows 14 and 15 */
    /* The active A14 diag_service layout maps publisher row 2 to its
     * knob action 8. Row 1 is audio Volume but maps to action 7 here.
     * The alternate layout accepts both. Never send a rotary delta. */
    ESW_DIAG_PUSH = 0x0040,
    DIAG_EDGE_WINDOW_MS = 500
};

typedef int (*devctl_fn)(int, int, void *, size_t, int *);
static devctl_fn native_devctl;
static pthread_once_t native_once = PTHREAD_ONCE_INIT;
static void bind_native(void)
{
    native_devctl = (devctl_fn)dlsym(RTLD_NEXT, "devctl");
}

static int publisher_recv(void *return_address, int fd, int cmd, void *data,
                          size_t nbytes, int *info)
{
    Dl_info image;
    const char *name;
    uint32_t length;

    if (cmd != CID_RECV || nbytes != CID_SIZE || info || fd < 0 || !data)
        return 0;
    if (!dladdr(return_address, &image) || !image.dli_fname ||
        (uintptr_t)return_address - (uintptr_t)image.dli_fbase != CID_RETURN ||
        (uintptr_t)data - (uintptr_t)image.dli_fbase != CID_BUFFER)
        return 0;
    name = strrchr(image.dli_fname, '/');
    if (strcmp(name ? name + 1 : image.dli_fname, "ButtonPublisherForFHI"))
        return 0;
    memcpy(&length, data, sizeof(length));
    return length == CID_BODY;
}

/* Only the stock I2C thread issues this call with this buffer. Other threads
 * never access either variable. Don't hold a process-wide lock across read().
 */
static int endpoint = -1;
static unsigned char consumed;
static unsigned int chord_remaining;

static int fail_endpoint(int error)
{
    if (endpoint >= 0)
        close(endpoint);
    endpoint = -1;
    consumed = 0;
    chord_remaining = 0;
    return error ? error : EIO;
}

static int transmit(unsigned char value)
{
    ssize_t n;
    do {
        n = write(endpoint, &value, 1);
    } while (n < 0 && errno == EINTR);
    return n == 1 ? 0 : fail_endpoint(n < 0 ? errno : EIO);
}

static int ready(void)
{
    struct termios cfg;
    int flags;
    endpoint = open("/dev/ser8", O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (endpoint < 0 || tcgetattr(endpoint, &cfg))
        return fail_endpoint(errno);
    cfg.c_iflag = cfg.c_oflag = cfg.c_lflag = 0;
    cfg.c_cflag = CS8 | CREAD | CLOCAL;
    cfg.c_cc[VMIN] = 1;
    cfg.c_cc[VTIME] = 0;
    if (cfsetispeed(&cfg, B115200) || cfsetospeed(&cfg, B115200) ||
        tcsetattr(endpoint, TCSANOW, &cfg))
        return fail_endpoint(errno);
    flags = fcntl(endpoint, F_GETFL);
    if (flags < 0 || fcntl(endpoint, F_SETFL, flags & ~O_NONBLOCK) < 0)
        return fail_endpoint(errno);
    /* A legacy 'R' helper understands Home only. */
    return transmit('M');
}

static int receive_panel(void *data)
{
    int error;
    unsigned char command;
    uint16_t switches = 0;
    uint32_t length = CID_BODY;
    unsigned char body[CID_BODY] = {
        [0] = 0x81, [1] = CID_BODY, [2] = 1, [13] = 2,
        [24] = 3, [26] = 4, [28] = 5, [31] = 0x0d
    };

    if (endpoint < 0) {
        error = ready();
        if (error)
            return error;
    }
    /* A subsequent receive means the stock publisher returned to its loop.
     * Acknowledgement does not assert that power or application gates passed.
     */
    if (consumed && !chord_remaining) {
        error = transmit(consumed);
        if (error)
            return error;
        consumed = 0;
    }
    if (chord_remaining) {
        /* The stock loop asks for each next sample. Once started, finish
         * locally even if the PC disconnects. Neutral precedes the ACK. */
        /* Model separate physical switch positions. The PPS listeners
         * run asynchronously. Use a quarter of A14's 500 ms inter-edge
         * window as a pulse width, never as a UI readiness condition. */
        struct timespec dwell = {0, DIAG_EDGE_WINDOW_MS * 1000000L / 4};
        while (nanosleep(&dwell, &dwell) < 0 && errno == EINTR) {}
        --chord_remaining;
        if (chord_remaining) {
            switches = ESW_SEEKS;
            if (!(chord_remaining & 1U))
                switches |= ESW_DIAG_PUSH;
        }
    } else {
        for (;;) {
            ssize_t n = read(endpoint, &command, 1);
            if (n < 0 && errno == EINTR)
                continue;
            if (n != 1)
                return fail_endpoint(n < 0 ? errno : EIO);
            if (command == 'H' || command == 'h' || command == 'F' || command == 'D')
                break;
        }
        consumed = command;
        if (command == 'H')
            switches = ESW_HOME;
        if (command == 'F' || command == 'D') {
            const unsigned int pushes = command == 'F' ? 2U : 6U;
            switches = ESW_SEEKS;
            chord_remaining = 2U * pushes + 1U;
        }
    }

    /* Little-endian switch mask. Both rotary deltas remain zero. */
    body[29] = (unsigned char)switches;
    body[30] = (unsigned char)(switches >> 8);
    for (unsigned i = 0; i < CID_BODY - 1; ++i)
        body[CID_BODY - 1] += body[i];
    memcpy(data, &length, sizeof(length));
    memcpy((unsigned char *)data + sizeof(length), body, sizeof(body));
    return 0;
}

int devctl(int fd, int cmd, void *data, size_t nbytes, int *info)
{
    int saved = errno;
    void *pc = __builtin_extract_return_addr(__builtin_return_address(0));
    if (publisher_recv(pc, fd, cmd, data, nbytes, info)) {
        int result = receive_panel(data);
        errno = saved;
        return result;
    }
    int rc = pthread_once(&native_once, bind_native);
    errno = saved;
    if (rc || !native_devctl || native_devctl == devctl)
        return rc ? rc : ENOSYS;
    return native_devctl(fd, cmd, data, nbytes, info);
}
