/* A short clock session between the isolated VM and the local test controller.
 * No external traffic, private identifiers or use of CarPlay service ports. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static const char *prepare_socket(int fd, uint16_t port)
{
    const struct timeval limit = { .tv_sec = 3 };
    const struct sockaddr_in local = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(0xc0000201)
    };
    const struct sockaddr_in peer = {
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(0xc0000202)
    };
    if (bind(fd, (const struct sockaddr *)&local, sizeof(local))) return "bind_error";
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit))) return "timeout_option_error";
    if (connect(fd, (const struct sockaddr *)&peer, sizeof(peer))) return "connect_error";
    return NULL;
}

static const char *sample(int fd, int *sent)
{
    /* RTCP version 2, type 210, eight 32-bit words. The actual receiver
     * owns synchronization. This probe never adjusts the guest clock. */
    struct timeval tv;
    if (gettimeofday(&tv, NULL)) return "clock_error";
    uint32_t request[8] = { htonl(0x80d20007) };
    request[6] = htonl((uint32_t)tv.tv_sec + 2208988800u);
    request[7] = htonl((uint32_t)(((uint64_t)tv.tv_usec << 32) / 1000000u));
    if (send(fd, request, sizeof(request), 0) != sizeof(request)) return "send_error";
    ++*sent;
    uint32_t reply[9];
    ssize_t n = recv(fd, reply, sizeof(reply), 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return "timeout_unknown";
        if (errno == ECONNREFUSED) return "peer_refused";
        if (errno == ENETUNREACH || errno == EHOSTUNREACH) return "unreachable";
        return "receive_error";
    }
    return (n == 32 && ntohl(reply[0]) == 0x80d30007 &&
            !memcmp(&reply[2], &request[6], 8) && (reply[4] || reply[5]) &&
            (reply[6] || reply[7])) ? "received" : "other";
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    const char *result = fd < 0 ? "open_error" : prepare_socket(fd, (uint16_t)port);
    /* A new request follows a matching reply, never a guessed delay.
     * Keep the same ephemeral socket across the initial and two follow-up
     * exchanges so a recreated relay cannot masquerade as a session. */
    int received = 0, sent = 0;
    while (!result && received < 3) {
        result = sample(fd, &sent);
        if (!strcmp(result, "received")) {
            received++;
            result = NULL;
        }
    }
    if (fd >= 0) close(fd);
    if (!result) result = "received";
    printf("GR86_CLOCK_SESSION matched=%d requested=%d\n", received, sent);
    printf("GR86_CONNECTED_UDP scope=isolated result=%s\n", result);
    return 0;
}
