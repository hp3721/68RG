/* The AP owner handles successive CarPlay sessions automatically.
 * Run the stock-health checks only while idle, never on a CSR thread. */
static char startup_id[1024];
static uint64_t next_probe;
static unsigned wait_seconds;
static bool blocked;
static uint64_t restore_until;

/* The player queries a capability marker only at discovery. A new route can
 * queue while StaOn settles. Admission requires a separate fresh check. */
static bool projection_alive(void)
{
    const char *name = "gr86-a14-projection-ready";

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t n = strlen(name);
    if (!n || n >= sizeof addr.sun_path)
        return false;
    memcpy(addr.sun_path + 1, name, n);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    bool ok =
        !connect(fd, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + 1 + n) &&
        gr86_peer_identity(fd, GR86_PEER_CARPLAY_OWNER);
    close(fd);
    return ok;
}

static bool admission_open(struct daemon_ctx *d)
{
    return !blocked && d->mode == OWNER_MODE_IDLE && d->ready_listener >= 0 &&
           d->select_listener >= 0 && d->claim_listener >= 0 && startup_id[0] && d->stable;
}

enum health_check { HEALTH_NONE, HEALTH_IDLE, HEALTH_SELECT, HEALTH_CLAIM, HEALTH_CANCEL };
static struct {
    pid_t child;
    int pipe;
    uint64_t end;
    enum health_check purpose;
} health = {.pipe = -1};

static void cancel_health(void)
{
    if (!health.child || health.purpose == HEALTH_CANCEL)
        return;
    if (getpgid(health.child) == health.child)
        (void)kill(-health.child, SIGKILL);
    else
        (void)kill(health.child, SIGKILL);
    health.purpose = HEALTH_CANCEL;
}

static void reap_cancelled(void)
{
    if (health.purpose != HEALTH_CANCEL)
        return;
    pid_t pid = waitpid(health.child, NULL, WNOHANG);
    if (!pid || (pid < 0 && errno == EINTR))
        return;
    close(health.pipe);
    health.child = 0;
    health.pipe = -1;
    health.purpose = HEALTH_NONE;
}

static bool launch_health(enum health_check purpose)
{
    const char *path = "/usr/bin/gr86-check-carplay-startup.sh";

    int p[2];
    if (pipe2(p, O_CLOEXEC | O_NONBLOCK))
        return false;
    pid_t child = fork();
    if (!child) {
        close(p[0]);
        if (setpgid(0, 0) || dup2(p[1], STDOUT_FILENO) < 0)
            _exit(2);
        close(p[1]);
        execl("/bin/sh", "sh", path, (char *)NULL);
        _exit(2);
    }
    close(p[1]);
    if (child < 0) {
        close(p[0]);
        return false;
    }
    health.child = child;
    health.end = mono_ms() + 1800;
    health.pipe = p[0];
    health.purpose = purpose;
    return true;
}

/* 0 in progress, 1 valid snapshot, -1 failure. Never borrow a result
 * from another selection or a previous admission stage. */
static int startup_snapshot(enum health_check purpose, char out[1024])
{
    if (!health.child)
        return launch_health(purpose) ? 0 : -1;
    if (health.purpose != purpose)
        return -1;
    int st = 0;
    pid_t pid = waitpid(health.child, &st, WNOHANG);
    if (!pid || (pid < 0 && errno == EINTR)) {
        if (mono_ms() < health.end && !g_stopping)
            return 0;
        cancel_health();
        return -1;
    }
    ssize_t n = read(health.pipe, out, 1024);
    close(health.pipe);
    health.pipe = -1;
    health.child = 0;
    health.purpose = HEALTH_NONE;
    if (pid < 0)
        return -1;
    if (!WIFEXITED(st) || WEXITSTATUS(st) || n < 2 || n >= 1024 || out[n - 1] != '\n' ||
        memchr(out, 0, n))
        return -1;
    out[n] = 0;
    return true;
}

static void withdraw_offer(struct daemon_ctx *d)
{
    cancel_health();
    int *fds[] = {&d->ready_listener, &d->claim_listener};
    for (unsigned i = 0; i < 2; i++) {
        if (*fds[i] >= 0)
            close(*fds[i]);
        *fds[i] = -1;
    }
    d->stable = false;
    restore_until = 0;
    startup_id[0] = 0;
    if (d->mode == OWNER_MODE_IDLE)
        snprintf(d->detail, sizeof d->detail, "waiting_for_readiness");
}

static bool idle_bridge(const simple_bridge_rep *r)
{
    return r->accepted && !r->reuse_blocked && r->scheduler_ready && r->wcm_ctl_ready &&
           r->can_start && r->phase == BRIDGE_PHASE_IDLE && !r->vif_added && !r->vif_tainted &&
           !r->ap_freeze_active;
}

static bool available(struct daemon_ctx *d)
{
    simple_bridge_req req = {
        .magic = SIMPLE_BRIDGE_MAGIC, .version = SIMPLE_BRIDGE_VER, .op = BRIDGE_OP_STATUS};
    simple_bridge_rep r = {0};
    return !blocked && d->mode == OWNER_MODE_IDLE && bridge_rpc(&d->bridge_fd, &req, &r) &&
           idle_bridge(&r);
}

static void refresh_offer(struct daemon_ctx *d, const char *claim, const char *ready)
{
    if (d->mode != OWNER_MODE_IDLE || blocked || mono_ms() < next_probe || d->carplay_sel_fd >= 0 ||
        (health.child && health.purpose != HEALTH_IDLE))
        return;
    if (!health.child && !projection_alive()) {
        if (!wait_seconds || d->ready_listener >= 0)
            daemon_log("Selected owner unavailable");
        withdraw_offer(d);
        snprintf(d->detail, sizeof d->detail, "waiting_for_selected_owner");
        next_probe = mono_ms() + 200;
        return;
    }
    bool bridge_idle = health.child || available(d);
    /* The marker advertises an attached control path. No selection ACK
     * or radio start until two stable snapshots and fresh health checks. */
    if (d->ready_listener < 0) {
        if (d->select_listener < 0 ||
            (d->claim_listener = bind_abstract(claim, SOCK_STREAM, 2)) < 0 ||
            (d->ready_listener = bind_abstract(ready, SOCK_STREAM, 16)) < 0) {
            daemon_log("Offer incomplete, withdrawing readiness and claim endpoints");
            withdraw_offer(d);
            goto retry;
        }
        daemon_log("Discovery ready, radio admission pending");
    }
    if (!bridge_idle) {
        if (restore_until && mono_ms() < restore_until) {
            next_probe = mono_ms() + 200;
            return;
        }
        if (d->ready_listener >= 0 || !wait_seconds)
            daemon_log("Waiting for idle TEL and scheduler");
        if (d->stable)
            withdraw_offer(d);
        startup_id[0] = 0;
        goto retry;
    }
    if (admission_open(d)) {
        next_probe = mono_ms() + 1500;
        return;
    }
    char snap[1024];
    int snapshot = startup_snapshot(HEALTH_IDLE, snap);
    if (!snapshot)
        return;
    if (snapshot < 0) {
        if (!wait_seconds || startup_id[0])
            daemon_log("Waiting for USB, services and SPNM activation");
        startup_id[0] = 0;
        goto retry;
    }
    if (!startup_id[0] || strcmp(startup_id, snap)) {
        strcpy(startup_id, snap);
        next_probe = mono_ms() + 2000;
        return;
    }
    if (!projection_alive() || !available(d) || d->select_listener < 0 ||
        (d->claim_listener < 0 && (d->claim_listener = bind_abstract(claim, SOCK_STREAM, 2)) < 0)) {
        daemon_log("Offer incomplete, withdrawing readiness and claim endpoints");
        withdraw_offer(d);
        goto retry;
    }
    d->stable = true;
    snprintf(d->detail, sizeof d->detail, "ready");
    daemon_log("Wireless CarPlay available, startup stable, all three endpoints listening");
    wait_seconds = 0;
    restore_until = 0;
    next_probe = mono_ms() + 1500;
    return;
retry:
    wait_seconds = wait_seconds < 8 ? (wait_seconds ? 2 * wait_seconds : 1) : 8;
    next_probe = mono_ms() + 1000u * wait_seconds;
}
