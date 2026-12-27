/* This AP has no WAN. Never send DNS or route offers for the car's home
 * connection. Keep leases separate from the short-lived config and pid. */
#define AP_LEASES_PATH "/data/" AP_PRIVATE_DIR "/dhcpd.leases"
static const char ap_dhcp_conf[] = "ddns-update-style none;\n"
                                   "ignore client-updates;\n"
                                   "authoritative;\n"
                                   "subnet 10.0.0.0 netmask 255.255.255.0 {\n"
                                   "  option routers 0.0.0.0;\n"
                                   "  option subnet-mask 255.255.255.0;\n"
                                   "  option broadcast-address 10.0.0.255;\n"
                                   "  range 10.0.0.3 10.0.0.253;\n"
                                   "  default-lease-time 604800;\n"
                                   "  min-lease-time 259200;\n"
                                   "  max-lease-time 907200;\n"
                                   "}\n";

static bool write_dhcp_config(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    bool ok =
        write(fd, ap_dhcp_conf, sizeof ap_dhcp_conf - 1) == (ssize_t)(sizeof ap_dhcp_conf - 1);
    return !close(fd) && ok;
}

/* ISC DHCP rewrites its database by renaming and keeping a backup. Open
 * the current inode each time. Never truncate or discard an existing DB. */
enum lease_op { LEASE_INIT, LEASE_CHECK, LEASE_SYNC };
static bool lease_store(enum lease_op op)
{
    if (geteuid() != 0)
        return false;
    int folder = open("/data/" AP_PRIVATE_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (folder < 0)
        return false;
    bool ok = identity_metadata(folder, true), have_backup = false;
    for (int backup = 1; ok && backup >= 0; --backup) {
        const char *name = backup ? "dhcpd.leases~" : "dhcpd.leases";
        int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        int fd = openat(folder, name, flags);
        if (fd < 0 && errno == ENOENT && backup)
            continue;
        if (fd < 0 && errno == ENOENT && op == LEASE_INIT && !have_backup)
            fd = openat(folder, name, flags | O_CREAT | O_EXCL, 0600);
        if (fd < 0) {
            ok = false;
            break;
        }
        struct stat st;
        ok = !syscall(SYS_fstat, fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
             st.st_nlink == 1 && (st.st_mode & 07777) == 0600;
        if (backup)
            have_backup = true;
        if (ok && !backup && op != LEASE_CHECK)
            ok = !fsync(fd);
        close(fd);
    }
    if (ok && op != LEASE_CHECK)
        ok = !fsync(folder);
    close(folder);
    return ok;
}
