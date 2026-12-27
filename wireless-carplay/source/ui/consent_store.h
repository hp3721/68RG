#ifndef GR86_STORE_H
#define GR86_STORE_H
/* Only wireless choices live here. Never feed these records to the USB manager. */
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include "phone_id.h"
#include "../receiver/display_name.h"
#define WIRELESS_SETTINGS "/data/gr86-wireless-settings"
enum { LIMIT = 5, CATALOG_FORMAT = 31 };
struct record {
    uint8_t address[6], allow, skip;
    char key[16];
    char phone[41];
};
struct catalog {
    uint8_t version;
    struct record rows[LIMIT];
};
static struct catalog records;
static bool loaded, revocation_failed;
extern int __fxstat(int, int, struct stat *);
static bool valid_store(int fd, bool dir)
{
    struct stat st;
    return fd >= 0 && !__fxstat(1, fd, &st) && st.st_uid == geteuid() &&
           (st.st_mode & 07777) == (dir ? 0700 : 0600) &&
           (dir ? S_ISDIR(st.st_mode)
                : S_ISREG(st.st_mode) && st.st_nlink == 1 &&
                      st.st_size == (off_t)sizeof(struct catalog));
}
static int folder(void)
{
    int d = open(WIRELESS_SETTINGS, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (valid_store(d, true))
        return d;
    if (d >= 0)
        close(d);
    return -1;
}
static bool valid_key(const char *s, char prefix)
{
    return s[0] == prefix && !s[15] && strspn(s + 1, "0123456789ABCDEF") == 14;
}
static bool normalized(const char *s)
{
    char tmp[41] = {0};
    return s && gr86_phone_id(tmp, s, strnlen(s, 41)) && !strcmp(s, tmp);
}
/* Optional 0600 display cache keyed by the random settings row. Keep the
 * existing consent file byte-compatible. Never infer permission from a label. */
static bool read_label(const char key[16], char out[128])
{
    if (!valid_key(key, 'W'))
        return false;
    int d = folder();
    if (d < 0)
        return false;
    int f = openat(d, key, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(d);
    if (f < 0)
        return false;
    struct stat st;
    bool ok = !__fxstat(1, f, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && st.st_size == 128 &&
              read(f, out, 128) == 128 && gr86_displayable(out);
    close(f);
    return ok;
}
static bool save_label(const char key[16], const char name[128])
{
    char old[128], buf[128] = {0};
    if (!valid_key(key, 'W') || !gr86_displayable(name) ||
        (read_label(key, old) && !strcmp(old, name)))
        return false;
    strcpy(buf, name);
    int d = folder();
    if (d < 0)
        return false;
    char tmp[48];
    snprintf(tmp, sizeof tmp, ".display.%ld", (long)getpid());
    int f = openat(d, tmp, O_CREAT | O_WRONLY | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool ok = false;
    if (f >= 0) {
        ok = write(f, buf, 128) == 128 && !fsync(f);
        if (close(f))
            ok = false;
        if (ok)
            ok = !renameat(d, tmp, d, key);
        if (!ok)
            unlinkat(d, tmp, 0);
        else
            (void)fsync(d);
    }
    close(d);
    return ok;
}
static bool load_store(void)
{
    if (revocation_failed)
        return false;
    if (loaded)
        return true;
    int d = folder();
    if (d < 0)
        return false;
    int f = openat(d, "choices", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    bool fresh = f < 0 && errno == ENOENT;
    close(d);
    struct catalog c = {.version = CATALOG_FORMAT};
    bool ok = fresh || (valid_store(f, false) && read(f, &c, sizeof c) == sizeof c &&
                        c.version == CATALOG_FORMAT);
    if (f >= 0)
        close(f);
    if (!ok)
        return false;
    for (int i = 0; i < LIMIT; i++) {
        struct record *r = &c.rows[i];
        if (!r->key[0]) {
            if (memcmp(r, &(struct record){0}, sizeof *r))
                return false;
            continue;
        }
        if (!valid_key(r->key, 'W') || r->allow > 1 || r->skip > 1 ||
            (r->phone[0] && !normalized(r->phone)) || !memcmp(r->address, (uint8_t[6]){0}, 6))
            return false;
        for (int j = 0; j < i; j++)
            if (!memcmp(c.rows[j].address, r->address, 6) || !memcmp(c.rows[j].key, r->key, 16) ||
                (r->phone[0] && !strcmp(c.rows[j].phone, r->phone)))
                return false;
    }
    records = c;
    return loaded = true;
}
static bool commit(const struct catalog *next)
{
    int d = folder();
    if (d < 0)
        return false;
    char tmp[48];
    snprintf(tmp, sizeof tmp, ".choices.%ld", (long)getpid());
    int f = openat(d, tmp, O_CREAT | O_WRONLY | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (f < 0) {
        close(d);
        return false;
    }
    bool ok = write(f, next, sizeof *next) == sizeof *next && !fsync(f);
    if (close(f))
        ok = false;
    if (ok)
        ok = !renameat(d, tmp, d, "choices");
    if (!ok)
        unlinkat(d, tmp, 0);
    else {
        for (int i = 0; i < LIMIT; i++)
            if (valid_key(records.rows[i].key, 'W') &&
                memcmp(records.rows[i].key, next->rows[i].key, 16))
                unlinkat(d, records.rows[i].key, 0);
        records = *next;
        if (fsync(d))
            ok = false;
    }
    close(d);
    return ok;
}
static int by_address(const uint8_t phone[6])
{
    for (int i = 0; i < LIMIT; i++)
        if (records.rows[i].key[0] && !memcmp(records.rows[i].address, phone, 6))
            return i;
    return -1;
}
static int by_key(const char *s)
{
    for (int i = 0; i < LIMIT; i++)
        if (!memcmp(records.rows[i].key, s, 16))
            return i;
    return -1;
}
static int by_phone(const char *s)
{
    if (s[0])
        for (int i = 0; i < LIMIT; i++)
            if (records.rows[i].key[0] && !strcmp(records.rows[i].phone, s))
                return i;
    return -1;
}
#endif
