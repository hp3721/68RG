/* Passive, emulator-only process launch trace for stock A14 windowrouter.
 * The exact-argv PATH wrapper preloads this into windowrouter alone.
 * No argv, environment, PPS payload, or device identity is recorded.
 */
#define _QNX_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned observations;
static volatile pid_t proxy_pid = -1;

static void trace(const char *format, ...) {
    char line[192];
    va_list args;
    int fd, length, saved = errno;
    if (__sync_fetch_and_add(&observations, 1) >= 128) return;
    va_start(args, format);
    length = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (length > 0 && (size_t)length < sizeof(line)) {
        fd = open("/dev/shmem/platform/gr86_windowrouter_spawn.log",
                  O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            (void)write(fd, line, (size_t)length);
            (void)close(fd);
        }
    }
    errno = saved;
}

static const char *basename_only(const char *file) {
    const char *slash;
    if (!file) return "";
    slash = strrchr(file, '/');
    return slash ? slash + 1 : file;
}

__attribute__((constructor)) static void probe_active(void) {
    int saved = errno;
    /* The wrapper supplies this preload only for the router. A spawned
     * WindowProxy must inherit the stock environment without this probe. */
    (void)unsetenv("LD_PRELOAD");
    trace("GR86_WR_TRACE active=1 router_pid=%ld\n", (long)getpid());
    errno = saved;
}

int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]) {
    static int (*real_call)(pid_t *, const char *,
                            const posix_spawn_file_actions_t *,
                            const posix_spawnattr_t *, char *const [],
                            char *const []);
    int result, saved;
    const char *name = basename_only(file);
    if (!real_call) real_call = dlsym(RTLD_NEXT, "posix_spawnp");
    if (!real_call) return ENOSYS;
    result = real_call(pid, file, file_actions, attrp, argv, envp);
    saved = errno;
    if (strcmp(name, "WindowProxy") == 0) {
        if (result == 0 && pid) proxy_pid = *pid;
        trace("GR86_WR_TRACE op=posix_spawnp name=WindowProxy return=%d child_pid=%ld errno=%d\n",
              result, result == 0 && pid ? (long)*pid : -1L,
              result != 0 ? saved : 0);
    }
    errno = saved;
    return result;
}

pid_t waitpid(pid_t pid, int *status, int options) {
    static pid_t (*real_call)(pid_t, int *, int);
    pid_t result, tracked;
    int saved, exit_code = -1, signal_number = -1;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "waitpid");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(pid, status, options);
    saved = errno;
    tracked = proxy_pid;
    if (tracked > 0 && (result == tracked || pid == tracked)) {
        if (result == tracked && status) {
            if (WIFEXITED(*status)) exit_code = WEXITSTATUS(*status);
            if (WIFSIGNALED(*status)) signal_number = WTERMSIG(*status);
        }
        trace("GR86_WR_TRACE op=waitpid name=WindowProxy return=%ld child_pid=%ld exit_code=%d signal=%d errno=%d\n",
              (long)result, (long)tracked, exit_code, signal_number,
              result < 0 ? saved : 0);
        if (result == tracked) proxy_pid = -1;
    }
    errno = saved;
    return result;
}
