#define _GNU_SOURCE
#include <poll.h>
#include <pthread.h>
#include "wire.h"
#include "../receiver/display_name.h"
#include "consent.h"
#include "handover.h"

struct route_state {
    int fd;
    bool requested, shown, bound;
    char usb[41];
    char sent;
    struct ui_request q;
};
static void route_revoke(struct route_state *r)
{
    if (r->shown)
        gr86_consent_cancel(r->q.serial);
    if (r->fd >= 0)
        close(r->fd);
    *r = (struct route_state){.fd = -1};
}
static void connect_route(struct route_state *r)
{
    if (r->fd >= 0)
        return;
    int fd = ui_socket(UI_CALLBACK, false);
    if (fd >= 0 && UI_OWNER(fd, GR86_PEER_CARPLAY_OWNER))
        r->fd = fd;
    else if (fd >= 0)
        close(fd);
}
static bool receive_request(struct route_state *r, short events)
{
    struct ui_request *q = &r->q;
    uint8_t empty[6] = {0};
    if (events != POLLIN)
        return false;
    if (r->requested) {
        struct ui_identity id;
        if (r->usb[0] || recv(r->fd, &id, sizeof id, MSG_TRUNC) != sizeof id ||
            id.serial != q->serial || memcmp(id.reserved, (unsigned char[7]){0}, 7) ||
            !gr86_phone_id(r->usb, id.usb, strnlen(id.usb, sizeof id.usb)) ||
            memcmp(r->usb, id.usb, sizeof id.usb))
            return false;
        return true;
    }
    if (recv(r->fd, q, sizeof *q, MSG_TRUNC) != sizeof *q || !q->serial ||
        q->version != UI_ROUTE_FORMAT || q->reserved || !memcmp(q->remote, empty, 6))
        return false;
    r->requested = true;
    return true;
}
static void publish(struct route_state *r, bool ready)
{
    if (!r->requested)
        return;
    char state = UI_PAUSED;
    if (!ready && r->shown) {
        gr86_consent_cancel(r->q.serial);
        r->shown = r->bound = false;
    }
    if (ready && (r->shown || gr86_handover_can_prompt())) {
        int result = r->shown ? gr86_consent_result(r->q.serial)
                              : gr86_consent_start(r->q.remote, r->q.serial, r->usb);
        r->shown = true;
        if (!r->bound && r->usb[0] && result >= -1) {
            gr86_consent_bind(r->q.serial, r->usb);
            r->bound = true;
            result = gr86_consent_result(r->q.serial);
        }
        state = result == 1    ? UI_ALLOWED
                : result == 0  ? UI_PAUSED
                : result == -1 ? UI_DENIED
                               : UI_FAILED;
    }
    if (state == UI_PAUSED && r->shown && gr86_consent_displayed(r->q.serial))
        state = UI_DISPLAYED;
    if (state == UI_ALLOWED && !gr86_handover_clear())
        state = UI_PAUSED;
    if (state != r->sent) {
        if (send(r->fd, &state, 1, MSG_DONTWAIT | MSG_NOSIGNAL) != 1)
            route_revoke(r);
        else {
            r->sent = state;
            /* Send approval first. Display lookup must never gate AP startup. */
            if (state == UI_ALLOWED)
                gr86_consent_name(r->q.serial, NULL);
        }
    }
}
static void *ui_worker(void *unused)
{
    (void)unused;
    int server = ui_socket(UI_SOCKET, true);
    if (server < 0)
        return NULL;
    int media = -1;
    uint64_t generation = 0;
    bool owned = false;
    bool reconnect = false;
    struct route_state r = {.fd = -1};
    connect_route(&r);
    for (;;) {
        struct pollfd f[] = {{server, POLLIN, 0},
                             {r.fd, POLLIN, 0},
                             {media, POLLIN, 0},
                             {gr86_handover_fd(), POLLIN, 0},
                             {gr86_consent_fd(), POLLIN, 0}};
        int rc = poll(f, sizeof f / sizeof f[0], -1);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0 || (f[0].revents & ~POLLIN) || (f[3].revents & ~POLLIN) ||
            (f[4].revents & ~POLLIN))
            break;
        if (f[1].revents && !receive_request(&r, f[1].revents)) {
            route_revoke(&r);
            if (reconnect) {
                reconnect = false;
                connect_route(&r);
            }
        }
        if (f[2].revents == POLLIN) {
            struct gr86_label label;
            if (recv(media, &label, sizeof label, MSG_TRUNC) == sizeof label && r.requested &&
                r.sent == UI_ALLOWED && label.serial == r.q.serial &&
                !memcmp(label.remote, r.q.remote, 6) && gr86_displayable(label.name))
                gr86_consent_name(label.serial, label.name);
        } else if (f[2].revents) {
            gr86_handover_end(generation);
            close(media);
            media = -1;
            owned = false;
        }
        if (f[0].revents & POLLIN) {
            int fd = accept4(server, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd >= 0) {
                if (UI_OWNER(fd, GR86_PEER_CARPLAY_OWNER)) {
                    if (r.fd >= 0)
                        reconnect = true;
                    else
                        connect_route(&r);
                } else if (UI_OWNER(fd, GR86_PEER_AP_OWNER) && media < 0) {
                    media = fd;
                    fd = -1;
                    ++generation;
                }
                if (fd >= 0)
                    close(fd);
            }
        }
        if (f[4].revents) {
            uint64_t n;
            ssize_t got = read(f[4].fd, &n, sizeof n);
            if (got < 0 && errno != EAGAIN && errno != EINTR)
                break;
        }
        bool ready = gr86_handover_ready();
        if (media >= 0 && gr86_handover_preempted(owned ? generation : 0)) {
            /* Release this generation even if BT already disconnected. */
            gr86_handover_end(generation);
            close(media);
            media = -1;
            owned = false;
        }
        if (media >= 0 && !owned) {
            struct pollfd life = {media, POLLIN, 0};
            if (!poll(&life, 1, 0))
                owned = gr86_handover_start(generation);
        }
        if (owned)
            gr86_screen_step(generation, media);
        publish(&r, ready && gr86_handover_attached());
    }
    route_revoke(&r);
    if (media >= 0) {
        gr86_handover_end(generation);
        close(media);
    }
    close(server);
    return NULL;
}
__attribute__((constructor)) static void ui_init(void)
{
    pthread_t t;
    if (!pthread_create(&t, NULL, ui_worker, NULL))
        pthread_detach(t);
}
