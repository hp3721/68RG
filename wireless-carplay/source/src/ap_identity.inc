/* Per-unit network identity. Provision before opening the readiness marker,
 * never in the selection loop. The AP owner owns this private
 * directory on /data, outside the diagnostic collection paths. */
#include <sys/file.h>

#define AP_PRIVATE_DIR "gr86-carplay-private"
#define AP_ID_FILE "wifi-v1"
#define AP_ID_NEW ".wifi-v1.new"

struct ap_identity {
    char version[4], ssid[33], key[21];
    uint8_t check[4];
};
_Static_assert(sizeof(struct ap_identity) == 62, "wifi-v1 layout");

/* CRC-32 for accidental corruption. Access control is by owner and mode. */
static uint32_t identity_check(const struct ap_identity *id)
{
    const unsigned char *data = (const unsigned char *)id;
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < offsetof(struct ap_identity, check); i++) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
    }
    return ~crc;
}

static bool identity_metadata(int fd, bool folder)
{
    struct stat st;
    if (syscall(SYS_fstat, fd, &st) || st.st_uid != geteuid())
        return false;
    if (folder)
        return S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0700;
    return S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
           st.st_size == (off_t)sizeof(struct ap_identity);
}

static bool read_identity(int fd, struct ap_identity *id)
{
    if (!identity_metadata(fd, false) || pread(fd, id, sizeof *id, 0) != (ssize_t)sizeof *id)
        return false;
    uint32_t check = identity_check(id);
    size_t len = strnlen(id->ssid, sizeof id->ssid);
    return !memcmp(id->version, "G861", 4) && !memcmp(id->check, &check, sizeof check) &&
           len >= 8 && len < sizeof id->ssid && id->ssid[len - 7] == '-' &&
           strspn(id->ssid + len - 6, "0123456789ABCDEF") == 6 && id->key[20] == 0 &&
           strspn(id->key, wpa2_alphabet) == 20;
}

static bool create_identity(int dir)
{
    struct ap_policy pol;
    load_policy(&pol);
    struct ap_identity id = {.version = "G861"};
    uint8_t suffix[3];
    char key[64] = {0};
    bool ok = false;
    if (!random_bytes(suffix, sizeof suffix) || !generate_wpa2_key(key, 20))
        goto done;
    snprintf(id.ssid, sizeof id.ssid, "%s-%02X%02X%02X", pol.ssid_prefix, (unsigned)suffix[0],
             (unsigned)suffix[1], (unsigned)suffix[2]);
    memcpy(id.key, key, sizeof id.key);
    uint32_t check = identity_check(&id);
    memcpy(id.check, &check, sizeof check);

    /* The directory lock serializes first boot. A leftover staging file
     * cannot have been offered to a phone. Never replace a bad live file. */
    if (unlinkat(dir, AP_ID_NEW, 0) && errno != ENOENT)
        goto done;
    int fd = openat(dir, AP_ID_NEW, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        goto done;
    ok = write(fd, &id, sizeof id) == (ssize_t)sizeof id && identity_metadata(fd, false) &&
         !fsync(fd);
    if (close(fd))
        ok = false;
    if (ok)
        ok = !renameat(dir, AP_ID_NEW, dir, AP_ID_FILE);
    if (!ok)
        (void)unlinkat(dir, AP_ID_NEW, 0);
done:
    secure_wipe(key, sizeof key);
    secure_wipe(&id, sizeof id);
    return ok;
}

static int open_identity(void)
{
    if (geteuid() != 0)
        return -1;
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    const int read_flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
    int parent = open("/data", flags);
    if (parent < 0)
        return -1;
    int dir = -1, fd = -1;
    struct ap_identity id = {0};
    if (mkdirat(parent, AP_PRIVATE_DIR, 0700) && errno != EEXIST)
        goto done;
    dir = openat(parent, AP_PRIVATE_DIR, flags);
    if (dir < 0 || !identity_metadata(dir, true) || flock(dir, LOCK_EX | LOCK_NB))
        goto done;
    fd = openat(dir, AP_ID_FILE, read_flags);
    if (fd < 0 && errno == ENOENT && create_identity(dir))
        fd = openat(dir, AP_ID_FILE, read_flags);
    if (fd >= 0 && (!read_identity(fd, &id) || fsync(dir) || fsync(parent))) {
        close(fd);
        fd = -1;
    }
done:
    secure_wipe(&id, sizeof id);
    if (dir >= 0)
        close(dir);
    close(parent);
    return fd;
}
