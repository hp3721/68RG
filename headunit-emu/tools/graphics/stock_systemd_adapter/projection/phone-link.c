/* Bounded link setup through the A14 iAP2 library. No device registration,
 * identification, accessory credentials, or application messages are sent.
 * See analysis/graphics/a14-phone-port.md for the verified A14 ABI.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>
#include "../../../bench/first_request.h"

/* Native little-endian config used by iAP2InitDeviceConnection, selector 4. */
struct syn_config {
    uint8_t version, window, retransmits, cumulative;
    uint16_t packet_size, retry_ms, ack_ms;
    uint8_t count, receive_window;
    uint16_t receive_size;
    uint8_t sessions[10][3];
};
_Static_assert(sizeof(struct syn_config) == 44 && offsetof(struct syn_config, sessions) == 14,
               "unexpected A14 link configuration");
static const struct syn_config bluetooth = {
    1, 1, 30, 1, 2048, 1500, 750, 2, 1, 128, {{10,0,1}, {12,2,1}}
};

typedef struct link_ref link_ref;
typedef struct packet_ref packet_ref;
/* A14 1706 uses the same timerfd and pending-signal entries that 1682
 * allocates for its per-device loop. This storage is private to this app.
 * None of it aliases an existing player, phone or broker object. */
struct device_loop {
    uint8_t reserved[0x10558];
    int timer;
    void (*callback)(void *, uint32_t);
    void *callback_context;
    uint8_t pending;
    packet_ref *packet;
    uint8_t tail[0x38];
};
struct run_loop {
    uint8_t reserved[0x18];
    link_ref *link;
};
_Static_assert(offsetof(struct device_loop, callback) == 0x10560 &&
               offsetof(struct device_loop, pending) == 0x10570 &&
               offsetof(struct device_loop, packet) == 0x10578 &&
               sizeof(struct device_loop) == 0x105b8 &&
               offsetof(struct run_loop, link) == 0x18, "expected A14 x86-64 ABI");
typedef void (*packet_cb)(link_ref *, packet_ref *);
typedef void (*event_cb)(link_ref *, int);
extern struct run_loop *iAP2LinkRunLoopCreateAccessory(
    const struct syn_config *, struct device_loop *, packet_cb, packet_cb,
    event_cb, event_cb, int, uint8_t, void *);
extern void iAP2LinkRunLoopAttached(struct run_loop *);
extern void iAP2LinkRunLoopDetached(struct run_loop *);
extern void iAP2LinkRunLoopDelete(struct run_loop *);
extern int iAP2LinkRunLoopRunOnce(struct run_loop *, packet_ref *);
extern uint32_t iAP2LinkGetMaxRecvPayloadSize(link_ref *);
extern packet_ref *iAP2PacketCreateEmptyRecvPacket(link_ref *);
extern const uint8_t *iAP2PacketGenerateBuffer(packet_ref *);
extern uint32_t iAP2PacketParseBuffer(const uint8_t *, uint32_t, packet_ref *,
                                       uint32_t, uint32_t *, uint32_t *, uint32_t *);
extern int iAP2PacketIsComplete(packet_ref *);
extern void iAP2PacketDelete(packet_ref *);
extern const uint8_t kIap2PacketDetectData[6];
extern uint32_t kIap2PacketDetectDataLen;

/* One process, one link, driven synchronously by this owner. Do not keep
 * library packet pointers past their callbacks or handle app traffic. */
static struct {
    uint8_t frame[26];
    size_t n;
    bool connected, invalid;
} out;

static void send_packet(link_ref *link, packet_ref *packet)
{
    (void)link;
    const uint8_t *p = iAP2PacketGenerateBuffer(packet);
    if (!p || out.n || p[0] != 0xff || p[1] != 0x5a || p[2] ||
        !((p[3] == 26 && p[4] == 0x80) || (p[3] == 9 && p[4] == 0x40))) {
        out.invalid = true;
        return;
    }
    out.n = p[3];
    memcpy(out.frame, p, out.n);
}

static void detect(link_ref *link, int finished)
{
    (void)link;
    if (finished) return;
    if (out.n || kIap2PacketDetectDataLen != 6) {
        out.invalid = true;
        return;
    }
    out.n = 6;
    memcpy(out.frame, kIap2PacketDetectData, out.n);
}

static void connected(link_ref *link, int up) { (void)link; out.connected = up == 1; }
static void unused_data(link_ref *link, packet_ref *p) { (void)link; (void)p; out.invalid = true; }

static bool pump(struct run_loop *loop, packet_ref *packet)
{
    int result;
    do {
        result = iAP2LinkRunLoopRunOnce(loop, packet);
        packet = NULL;
    } while (result == 1 && !out.invalid);
    return result == 0 && !out.invalid;
}

static bool consume(struct run_loop *loop, const uint8_t *src, uint32_t n)
{
    link_ref *link = loop->link;
    uint32_t max = iAP2LinkGetMaxRecvPayloadSize(link) + 10, detected = 0;
    if (max < n) return false;
    packet_ref *packet = iAP2PacketCreateEmptyRecvPacket(link);
    if (!packet) return false;
    if (iAP2PacketParseBuffer(src, n, packet, max, &detected, NULL, NULL) != n ||
        iAP2PacketIsComplete(packet) != 1 || (detected != 0) != (n == 6)) {
        iAP2PacketDelete(packet);
        return false;
    }
    out.n = 0;
    return pump(loop, packet); /* The link consumes the packet. */
}

static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static bool timed_out;
static bool transfer(int fd, void *buffer, size_t n, bool sending, int64_t until)
{
    uint8_t *p = buffer;
    while (n) {
        struct pollfd item = { .fd = fd, .events = sending ? POLLOUT : POLLIN };
        int64_t now = monotonic_ms();
        if (now < 0) return false;
        if (now >= until) { timed_out = true; return false; }
        int rc = poll(&item, 1, (int)(until - now));
        if (rc < 0 && errno == EINTR) continue;
        if (!rc) { timed_out = true; return false; }
        if (rc < 0 || !(item.revents & item.events)) return false;
        ssize_t count = sending ? write(fd, p, n) : read(fd, p, n);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count <= 0) return false;
        p += count;
        n -= (size_t)count;
    }
    return true;
}

static const char *negotiate(struct run_loop *loop, int fd, bool paired, int64_t end)
{
    uint8_t incoming[32], ready[] = "A14?";
    if (!transfer(fd, ready, 4, true, end) || !transfer(fd, incoming, 1, false, end) ||
        incoming[0] != 'Y') return "ready";
    iAP2LinkRunLoopAttached(loop);
    if (!pump(loop, NULL) || out.n != 6 || memcmp(out.frame, "\xff\x55\x02\0\xee\x10", 6))
        return "attach";
    if (!transfer(fd, out.frame, out.n, true, end) || !transfer(fd, incoming, 6, false, end)
        || memcmp(incoming, out.frame, 6)) return "detection";
    if (!consume(loop, incoming, 6) || out.n != 26 || !valid_syn(out.frame, 26, 0x80) ||
        memcmp(out.frame + 19, bluetooth.sessions, 6)) return "syn";
    if (!transfer(fd, out.frame, out.n, true, end) || !transfer(fd, incoming, 9, false, end))
        return "syn_io";
    unsigned n = incoming[3];
    if (n < 20 || n > sizeof(incoming) || !header_ok(incoming, n, 0xc0) ||
        incoming[6] != out.frame[5] || !transfer(fd, incoming + 9, n - 9, false, end) ||
        !valid_syn(incoming, n, 0xc0)) return "reply";
    uint8_t peer_seq = incoming[5];
    if (!consume(loop, incoming, n) || !out.connected || out.n != 9 ||
        !header_ok(out.frame, 9, 0x40) || out.frame[6] != peer_seq || out.frame[7])
        return "link";
    if (!transfer(fd, out.frame, out.n, true, end)) return "ack_io";
    if (!paired) return "link_ack";
    /* This bounded check ends at the first empty request. It has no
     * identity provider, application handler, or further transmit path. */
    if (!transfer(fd, incoming, 16, false, end) ||
        !first_request(incoming, peer_seq, out.frame[5])) return "request";
    return "first_request";
}

const char *phone_link_check(int fd, bool paired)
{
    int64_t start = monotonic_ms();
    if (start < 0) return "clock";
    memset(&out, 0, sizeof out);
    timed_out = false;
    struct device_loop device = { .timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC) };
    if (device.timer < 0) return "clock";
    struct run_loop *loop = iAP2LinkRunLoopCreateAccessory(
        &bluetooth, &device, send_packet, unused_data, connected, detect, 1, 128, NULL);
    const char *result = "create";
    if (loop) {
        result = negotiate(loop, fd, paired, start + 60000);
        iAP2LinkRunLoopDetached(loop);
        iAP2LinkRunLoopDelete(loop);
    }
    close(device.timer);
    return timed_out ? "timeout" : result;
}
