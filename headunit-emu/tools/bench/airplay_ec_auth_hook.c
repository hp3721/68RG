/* Emulator-only A14 MFi-SAP EC signing adapter.
 *
 * A14 hashes its two 32-byte Curve25519 public keys with SHA-1 before asking
 * MFiPlatform_CreateSignature for a signature. A P-256 MFi identity instead
 * signs SHA-256 of the same 64 bytes and returns a raw 64-byte r||s value.
 * The stock receiver still owns the session, AES-CTR wrapping and response.
 *
 * This independent implementation follows the approach documented by the
 * GPL-3.0 MIB2Q project (hook/wireless/mfi_file.c), without copying its code.
 * It is enabled only by GR86_AIRPLAY_EC=1 in the QEMU guest.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef int (*sha1_init_fn)(void *);
typedef int (*sha1_update_fn)(void *, const void *, size_t);
typedef int (*sha1_final_fn)(unsigned char *, void *);
typedef unsigned char *(*sha256_fn)(const unsigned char *, size_t, unsigned char *);
typedef int32_t (*mfi_sign_fn)(const void *, size_t, uint8_t **, size_t *);

static __thread struct {
    void *ctx;
    uint8_t pair[64];
    size_t used;
    unsigned chunks;
    int overflow;
    int pending;
    uint8_t sha1[20];
    uint8_t sha256[32];
} capture;

static int enabled(void)
{
    const char *value = getenv("GR86_AIRPLAY_EC");
    return value && value[0] == '1' && value[1] == 0;
}

static void clear_bytes(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

int SHA1_Init(void *ctx)
{
    sha1_init_fn next = (sha1_init_fn)dlsym(RTLD_NEXT, "SHA1_Init");
    int rc = next ? next(ctx) : 0;
    if (enabled()) {
        clear_bytes(&capture, sizeof capture);
        if (rc == 1) capture.ctx = ctx;
    }
    return rc;
}

int SHA1_Update(void *ctx, const void *bytes, size_t length)
{
    sha1_update_fn next = (sha1_update_fn)dlsym(RTLD_NEXT, "SHA1_Update");
    int rc = next ? next(ctx, bytes, length) : 0;
    if (enabled() && rc == 1 && capture.ctx == ctx && !capture.overflow) {
        if (bytes && length == 32 && capture.chunks < 2 &&
            length <= sizeof capture.pair - capture.used) {
            memcpy(capture.pair + capture.used, bytes, length);
            capture.used += length;
            capture.chunks++;
        } else {
            capture.overflow = 1;
        }
    }
    return rc;
}

int SHA1_Final(unsigned char *digest, void *ctx)
{
    sha1_final_fn next = (sha1_final_fn)dlsym(RTLD_NEXT, "SHA1_Final");
    int rc = next ? next(digest, ctx) : 0;
    if (enabled() && capture.ctx == ctx) {
        if (rc == 1 && digest && !capture.overflow &&
            capture.chunks == 2 && capture.used == 64) {
            sha256_fn sha256 = (sha256_fn)dlsym(RTLD_NEXT, "SHA256");
            if (sha256 && sha256(capture.pair, 64, capture.sha256)) {
                memcpy(capture.sha1, digest, sizeof capture.sha1);
                capture.pending = 1;
            }
        }
        capture.ctx = NULL;
        capture.used = 0;
        capture.chunks = 0;
        capture.overflow = 0;
        clear_bytes(capture.pair, sizeof capture.pair);
    }
    return rc;
}

static int connect_signer(void)
{
    struct sockaddr_in address;
    struct pollfd waiting;
    struct timeval deadline = {1, 0};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) goto fail;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
#ifdef GR86_EC_TEST_LOOPBACK
    address.sin_port = htons(19712);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) goto fail;
#elif defined(GR86_RECEIVER_DEVICE_LAN)
    address.sin_port = htons(19704);
    if (inet_pton(AF_INET, "192.0.2.14", &address.sin_addr) != 1) goto fail;
#else
    address.sin_port = htons(19702);
    if (inet_pton(AF_INET, "192.0.2.2", &address.sin_addr) != 1) goto fail;
#endif
    if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0 && errno != EINPROGRESS)
        goto fail;
    waiting.fd = fd;
    waiting.events = POLLOUT;
    if (poll(&waiting, 1, 1000) != 1 || !(waiting.revents & POLLOUT)) goto fail;
    int error = 0;
    socklen_t error_len = sizeof error;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0 || error != 0)
        goto fail;
    if (fcntl(fd, F_SETFL, flags) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &deadline, sizeof deadline) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline) != 0)
        goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}

static int exact_write(int fd, const uint8_t *data, size_t length)
{
    while (length) {
        ssize_t n = send(fd, data, length, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        data += n;
        length -= (size_t)n;
    }
    return 0;
}

static int exact_read(int fd, uint8_t *data, size_t length)
{
    while (length) {
        ssize_t n = recv(fd, data, length, 0);
        if (n <= 0) return -1;
        data += n;
        length -= (size_t)n;
    }
    return 0;
}

/* Host signer protocol: E + digest32 -> BE length 64 + raw P-256 r||s. */
static int sign_digest(const uint8_t digest[32], uint8_t signature[64])
{
    uint8_t request[33], length[2];
    int fd = connect_signer();
    if (fd < 0) return -1;
    request[0] = 'E';
    memcpy(request + 1, digest, 32);
    int rc = exact_write(fd, request, sizeof request);
    if (rc == 0) rc = exact_read(fd, length, sizeof length);
    if (rc == 0 && (length[0] != 0 || length[1] != 64)) rc = -1;
    if (rc == 0) rc = exact_read(fd, signature, 64);
    clear_bytes(request, sizeof request);
    close(fd);
    return rc;
}

int32_t MFiPlatform_CreateSignature(const void *digest, size_t length,
                                    uint8_t **signature, size_t *signature_length)
{
    mfi_sign_fn next = (mfi_sign_fn)dlsym(RTLD_NEXT, "MFiPlatform_CreateSignature");
    if (!enabled() || !digest || length != 20 || !signature || !signature_length ||
        !capture.pending || memcmp(digest, capture.sha1, 20) != 0)
        return next ? next(digest, length, signature, signature_length) : -1;

    uint8_t raw[64];
    uint8_t *owned = NULL;
    *signature = NULL;
    *signature_length = 0;
    capture.pending = 0;
    int rc = sign_digest(capture.sha256, raw);
    clear_bytes(capture.sha1, sizeof capture.sha1);
    clear_bytes(capture.sha256, sizeof capture.sha256);
    if (rc == 0) {
        owned = malloc(64);
        if (!owned) rc = -1;
        else {
            memcpy(owned, raw, 64);
            *signature = owned;
            *signature_length = 64;
        }
    }
    clear_bytes(raw, sizeof raw);
    return rc;
}
