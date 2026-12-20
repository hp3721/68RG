/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Standalone, private BR/EDR controller using BlueZ's emulator/btdev.h.
 * stdin: H4 commands and ACL. stdout: H4 events and ACL. Both pair modes
 * prefixes each packet in both directions with a local endpoint (0 or 1).
 * No host HCI, vhci, sockets, persistence or access to real devices.
 */
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <unistd.h>

#include "emulator/btdev.h"
#include "src/shared/mainloop.h"

/* Provided only by the verified disposable build in build_controller.sh. */
void gr86_btdev_two_acl(struct btdev *dev);

/* BCSP carries the HCI header and data, excluding the H4 type byte. */
enum { H4_COMMAND = 1, H4_ACL = 2, H4_EVENT = 4, MAX_H4 = 1 + 4095 };

/* The pinned BREDR btdev reports HCI and LMP 0x05 (Core 3.0 + HS).
 * Its link policy word includes bit 3 (Park). Allowing a policy bit
 * does not enable a radio feature or report a mode transition. */
enum { CLASSIC_30_POLICY = 0x000f };

struct transport;
struct peer {
    struct btdev *controller;
    struct transport *transport;
    uint8_t endpoint;
    uint8_t inquiry_scan_type;
    /* The private pair can have just one BR/EDR ACL link. */
    bool initiated, connected, two_acl;
    uint8_t role;
    uint16_t handle, default_policy, policy;
};

static uint16_t le16(const uint8_t *data)
{
    return data[0] | (uint16_t)(data[1] << 8);
}

/* Follow the link that btdev actually completes. 5.88 cmd_accept_conn_complete
 * does not perform a role switch. A role preference alone cannot change it.
 * The initiating controller therefore starts as Central. */
static void observe_connection(struct peer *p, const uint8_t *h4, size_t len)
{
    if (len < 4 || h4[0] != H4_EVENT) return;
    if (len == 14 && h4[1] == 3 && h4[12] == 1) {
        if (!h4[3]) {
            p->handle = le16(h4 + 4);
            p->connected = true;
            p->role = p->initiated ? 0 : 1;
            p->policy = p->default_policy;
        }
        p->initiated = false;
    } else if (len == 7 && h4[1] == 5 && !h4[3] && p->connected &&
               le16(h4 + 4) == p->handle) {
        p->connected = false;
        p->policy = 0;
    } else if (len == 11 && h4[1] == 0x12 && !h4[3] && p->connected && h4[10] <= 1) {
        p->role = h4[10];
    } else if (len == 7 && h4[1] == 0x0f && h4[3] && le16(h4 + 5) == 0x0405) {
        p->initiated = false;
    }
}

struct transport {
    struct peer peers[2];
    uint8_t frame[1 + MAX_H4];
    size_t used;
    bool pair_check;
    bool failed;
};

/* btdev 5.88 models inquiry mode and page scan type, but has no
 * Read/Write Inquiry Scan Type handler. Keep the setting on this one
 * virtual controller. There is no physical RF scheduling in btdev. */
static void controller_command(uint16_t opcode, const void *data, uint8_t len,
                               btdev_callback callback, void *user_data)
{
    struct peer *p = user_data;
    const uint8_t *params = data;
    uint8_t status = 0;
    if (p->transport->pair_check) {
        if (opcode == 0x0405 && len == 13 && !p->connected)
            p->initiated = true;
        if (opcode == 0x0409 && len == 7 && !p->connected)
            p->initiated = false;
        /* Both policy commands use the same interpretation. RFU bit
         * fields are ignored on receipt and read back as zero. */
        if (opcode == 0x080e || opcode == 0x080f) {
            uint8_t result[3] = {0};
            if (len != (opcode == 0x080f ? 2 : 0)) {
                result[0] = 0x12;
            } else if (opcode == 0x080f) {
                p->default_policy = le16(params) & CLASSIC_30_POLICY;
            } else {
                result[1] = (uint8_t)p->default_policy;
                result[2] = (uint8_t)(p->default_policy >> 8);
            }
            btdev_command_complete(callback, result, opcode == 0x080e ? 3 : 1);
            return;
        }
        if (opcode == 0x0809 || opcode == 0x080c || opcode == 0x080d) {
            uint8_t result[5] = {0};
            if (len >= 2) memcpy(result + 1, params, 2);
            if (len != (opcode == 0x080d ? 4 : 2))
                result[0] = 0x12; /* Invalid HCI Command Parameters */
            else if (!p->connected || le16(params) != p->handle)
                result[0] = 0x02; /* Unknown Connection Identifier */
            else if (opcode == 0x0809)
                result[3] = p->role;
            else if (opcode == 0x080c) {
                result[3] = (uint8_t)p->policy;
                result[4] = (uint8_t)(p->policy >> 8);
            } else
                p->policy = le16(params + 2) & CLASSIC_30_POLICY;
            btdev_command_complete(callback, result,
                opcode == 0x0809 ? 4 : opcode == 0x080c ? 5 : 3);
            return;
        }
    }
    if (opcode == 0x0c42) {
        uint8_t result[2] = { len ? 0x12 : 0, p->inquiry_scan_type };
        btdev_command_complete(callback, result, sizeof result);
        return;
    }
    if (opcode == 0x0c43) {
        if (len != 1 || *(const uint8_t *)data > 1)
            status = 0x12;
        else
            p->inquiry_scan_type = *(const uint8_t *)data;
        btdev_command_complete(callback, &status, 1);
        return;
    }
    if (opcode == 0x0c03 && !len) {
        p->inquiry_scan_type = 0;
        p->initiated = p->connected = false;
        p->policy = p->default_policy = 0;
        /* Synchronous HCI Reset calls btdev_init_param, restoring one slot. */
        btdev_command_default(callback);
        if (p->two_acl) gr86_btdev_two_acl(p->controller);
        return;
    }
    btdev_command_default(callback);
}

/* Return zero while accumulating a header and SIZE_MAX for an invalid type. */
static size_t h4_size(const uint8_t *packet, size_t used, bool outgoing)
{
    if (packet[0] == H4_ACL)
        return used < 5 ? 0 : 5u + packet[3] + 256u * packet[4];
    if (outgoing && packet[0] == H4_EVENT)
        return used < 3 ? 0 : 3u + packet[2];
    if (!outgoing && packet[0] == H4_COMMAND)
        return used < 4 ? 0 : 4u + packet[3];
    return SIZE_MAX;
}

static void fail_transport(struct transport *t)
{
    t->failed = true;
    mainloop_quit();
}

static void send_packet(const struct iovec *iov, int count, void *data)
{
    struct peer *p = data;
    struct transport *t = p->transport;
    uint8_t frame[1 + MAX_H4];
    size_t prefix = t->pair_check ? 1 : 0;
    size_t used = 0;

    if (t->failed) return;
    if (prefix) frame[0] = p->endpoint;
    /* Check the entire callback before writing even the first byte. */
    for (int i = 0; i < count; ++i) {
        if (!iov[i].iov_len) continue;
        if (!iov[i].iov_base || iov[i].iov_len > MAX_H4 - used) {
            fail_transport(t);
            return;
        }
        memcpy(frame + prefix + used, iov[i].iov_base, iov[i].iov_len);
        used += iov[i].iov_len;
    }
    if (!used || h4_size(frame + prefix, used, true) != used) {
        fail_transport(t);
        return;
    }
    if (t->pair_check) observe_connection(p, frame + prefix, used);
    for (size_t sent = 0; sent < prefix + used; ) {
        ssize_t n = write(STDOUT_FILENO, frame + sent, prefix + used - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            fail_transport(t);
            return;
        }
        sent += (size_t)n;
    }
}

static void input(int fd, uint32_t events, void *data)
{
    struct transport *t = data;
    size_t prefix = t->pair_check ? 1 : 0;
    uint8_t buf[1024];
    ssize_t n = read(fd, buf, sizeof buf);
    (void)events;
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
    if (n <= 0) {
        if (t->used || n < 0) t->failed = true;
        mainloop_quit();
        return;
    }
    for (ssize_t i = 0; i < n; ++i) {
        if (t->used >= prefix + MAX_H4 ||
            (prefix && !t->used && buf[i] > 1)) {
            fail_transport(t);
            return;
        }
        t->frame[t->used++] = buf[i];
        if (t->used == prefix) continue;
        size_t wanted = h4_size(t->frame + prefix, t->used - prefix, false);
        if (wanted > MAX_H4) {
            fail_transport(t);
            return;
        }
        if (wanted == t->used - prefix) {
            unsigned index = prefix ? t->frame[0] : 0;
            btdev_receive_h4(t->peers[index].controller, t->frame + prefix,
                             (uint16_t)wanted);
            t->used = 0;
            if (t->failed) return;
        }
    }
}

int main(int argc, char **argv)
{
    struct transport t = {0};
    int result = 1;
    const bool two_acl = argc == 3 && !strcmp(argv[2], "--two-acl");
    const bool paired = argc == 2 || two_acl;
    const bool bench = paired && !strcmp(argv[1], "--bench");
    if (bench || (paired && !strcmp(argv[1], "--pair-check")))
        t.pair_check = true;
    else if (argc != 1)
        return 2;
    unsigned count = t.pair_check ? 2 : 1;
    signal(SIGPIPE, SIG_IGN);
    mainloop_init();
    for (unsigned i = 0; i < count; ++i) {
        struct peer *p = &t.peers[i];
        p->transport = &t;
        p->endpoint = i;
        /* The independent Bumble host initializes both event masks. Keep
         * the original Classic controller at the guest end in every mode. */
        p->controller = btdev_create(bench && i == 1 ?
                    BTDEV_TYPE_BREDRLE : BTDEV_TYPE_BREDR, i + 1);
        if (!p->controller) goto done;
        p->two_acl = two_acl && i == 0;
        if (p->two_acl) gr86_btdev_two_acl(p->controller);
        btdev_get_commands(p->controller)[12] |= 0x30;
        if (t.pair_check) {
            btdev_get_commands(p->controller)[4] |= 0x80;
            btdev_get_commands(p->controller)[5] |= 0x06;
        }
        btdev_get_features(p->controller)[3] |= 0x10;
        btdev_set_command_handler(p->controller, controller_command, p);
        btdev_set_send_handler(p->controller, send_packet, p);
    }
    result = 2;
    if (mainloop_add_fd(STDIN_FILENO, EPOLLIN | EPOLLHUP | EPOLLERR,
                        input, &t, NULL) < 0) goto done;
    /* Core Vol 4, Part E, 4.1 and 7.7.15. Announce the controller's
     * single command credit when the command input is actually ready.
     * Opcode zero is unsolicited. All commands, including Reset, still
     * go through btdev and return their own independent completions. */
    uint8_t credit[] = { 0x04, 0x0f, 4, 0, 1, 0, 0 };
    struct iovec startup = { .iov_base = credit, .iov_len = sizeof credit };
    for (unsigned i = 0; i < count; ++i)
        send_packet(&startup, 1, &t.peers[i]);
    result = 3;
    if (t.failed) goto done;
    result = mainloop_run() || t.failed ? 3 : 0;
done:
    for (unsigned i = 0; i < count; ++i)
        if (t.peers[i].controller) btdev_destroy(t.peers[i].controller);
    return result;
}
